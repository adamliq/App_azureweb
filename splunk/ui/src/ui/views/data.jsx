// Data (DESIGN.md 13.6): the source, baselines (plan, build, append, export, import), analysis
// (analyse, learn, re-score, tune), jobs to resume, IR diagnostics, the vector store and runs.
// Actions the engine build does not implement yet are disabled with the reason.
import { useContext, useEffect, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync, ErrorNote } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { Chart, binsOption } from "../charts.jsx";
import { fmtNum, fmtBytes, fmtTime, fmtPct, fmtScore, gbPair } from "../format.js";
import { download, exportName, readMaybeGzip, importTextSize, importRefusal } from "../download.js";
import { runDemo, runDemoTarget, runDemoScenario, demoLiveWindow } from "../demo.js";
import { checkTarget, targetEstimateText } from "../model/lookup.js";
import { targetParams } from "../../engine/target.js";
import { MemoryGuard } from "../components/MemoryGuard.jsx";
import { importSource, Modal } from "../components/Allowlist.jsx";
import { SampledBadge } from "../components/SampledBadge.jsx";
import { planText, quotaLine, clampBudget, budgetHint, refusalOf, refusalActions, REFUSAL_TITLE, baselineCliText } from "../model/sampled.js";
import { sampleMinPct, setSessionSampleMin } from "../prefs.js";
import { fmtBp } from "../../engine/sampling.js";
import { slicedPlanText, slicedBudgetHint, builtText, cacheCellText, cacheOf, resumeOffer, jobCellsText, defaultBaselineWindow, sinceText } from "../model/sliced.js";

/**
 * The preflight of a Splunk window (splunk/PERFORMANCE.md "Memory guard"): the plan (k probe,
 * census, skew, extras census) and the engine's memory estimate, as one "Estimating the window"
 * job. → {plan, mem} or null (the job panel showed the error).
 */
export async function preflightWindow(api, runOp, req, { learn = false, baseline = true, params = {} } = {}) {
  if (!api.has("planIr") || !api.has("memEstimate")) return { plan: null, mem: null };
  return runOp("planIr", async (signal) => {
    const plan = await api.call("planIr", req, { signal });
    const mem = await api.call("memEstimate", { plan, learn, detail: true, baseline }, { signal });
    return { plan, mem };
  }, { params: { source: "splunk", window: [req.earliest, req.latest], ...params } }).catch(() => null);
}

/** "about 1.2 GB of the 2.8 GB this tab can use" */
export const memLine = (m) => {
  if (!m || !Number.isFinite(m.est) || !Number.isFinite(m.budget)) return "";
  const [e, b] = gbPair(m.est, m.budget);
  return `about ${e} of memory of the ${b} this tab can use`;
};

const NEEDS_ENGINE = "Needs the browser engine, which this build does not include yet.";

/** An IP allow-list file by its name (DESIGN.md 29, R22): .csv, .txt or .json (never .gz or
 * .jsonl) whose name holds allowlist or whitelist; IR content wins, and a .json must hold an
 * entries list and no anomalies (a report saved as allowlist-review.json stays a report). */
export const ALLOWLIST_NAME = /(allow|white)[-_. ]?list/i;
function isAllowlistFile(n, head) {
  if (!ALLOWLIST_NAME.test(n)) return false;
  if (head.startsWith("#wp") || head.startsWith("cat,")) return false;
  if (/\.(csv|txt)$/.test(n)) return true;
  return /\.json$/.test(n) && head.includes('"entries"') && !head.includes('"anomalies"');
}

/** Classify a dropped file by name and first bytes: ir | report | state | config | allowlist | unknown. */
export function classifyFile(name, head = "") {
  const n = name.toLowerCase();
  if (isAllowlistFile(n, head)) return "allowlist";
  if (/\.wpir(\.csv)?(\.gz)?$|\.csv(\.gz)?$/.test(n)) return "ir";
  if (/\.tar(\.gz)?$|\.tgz$|state.*\.gz$/.test(n)) return "state";
  if (/config.*\.json$/.test(n)) return "config";
  if (/ctx_input.*\.json$/.test(n)) return "ctx_input";
  if (/\.(json|jsonl)(\.gz)?$/.test(n)) return "report";
  if (head.startsWith("#wp") || head.startsWith("cat,")) return "ir";
  return "unknown";
}

function Btn({ api, method, children, onClick, primary, disabled, disabledTitle = "", testid = undefined }) {
  const ok = api.has(method);
  return <button class={`wp-btn${primary ? " primary" : ""}`} type="button" data-testid={testid} disabled={!ok || disabled} title={!ok ? NEEDS_ENGINE : disabled ? disabledTitle : ""} onClick={onClick}>{children}</button>;
}

// The form keeps its values while the analyst visits other tabs (the view remounts).
const KEPT = new Map();
function useKept(key, init) {
  const [v, set] = useState(() => (KEPT.has(key) ? KEPT.get(key) : init));
  return [v, (x) => { KEPT.set(key, x); set(x); }];
}

/** "2026-12-14T00:00:06Z" → "12-14 00:00" (the full value is in the cell's title). */
const shortTs = (v) => (typeof v === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(v) ? `${v.slice(5, 10)} ${v.slice(11, 16)}` : String(v ?? ""));
const isoLocal = (d) => new Date(d).toISOString().slice(0, 16);

/**
 * "Analyse one IP" (splunk/DESIGN.md 22.8): a targeted run of one address or range (or up to 16)
 * against the baseline. In Splunk only the target's web rows are fetched (and every extra-source
 * row, counted by Estimate); in the demo the live IR is read in full and the engine keeps the target's views; with
 * files, the chosen live IR files. The run never learns.
 */
/** The "Use baseline" title of the Analyse one IP card (splunk/DESIGN.md 22.12) */
export function useBaselineTitle(loaded, saved) {
  if (loaded) return "Compare with the loaded baseline. Untick to analyse from the window alone: no outlier score, seen-before or novelty, and campaigns from this run only.";
  if (saved) return "No baseline is loaded: the address is analysed from the window alone. Load a saved baseline to compare against it.";
  return "No baseline yet: the address is analysed from the window alone. Build or import a baseline to compare against past behaviour.";
}

function TargetCard({ loaded, saved, NO_BASELINE, refresh, openSummary }) {
  const { api, env, runOp, toast, focus, setFocus, investigate, setBadge } = useContext(Ctx);
  const now = Date.now(), hour = 3600e3;
  const [ips, setIps] = useKept("tips", "");
  const [twin, setTwin] = useKept("twin", { earliest: isoLocal(Math.floor(now / hour) * hour - 24 * hour), latest: isoLocal(Math.floor(now / hour) * hour) });
  const [est, setEst] = useKept("testimate", null);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [files, setFiles] = useState([]);
  const [demoWin, setDemoWin] = useState(null);
  const [guard, setGuard] = useState(null);           // the memory guard's choices
  // "Use baseline" (22.12): on by default when a baseline is loaded; forced off without one
  const [useBaseline, setUseBaseline] = useState(!!loaded);
  useEffect(() => setUseBaseline(!!loaded), [loaded]);
  const field = useRef(null);
  const card = useRef(null);
  const toEpoch = (x) => Math.floor(Date.parse(`${x}:00Z`) / 1000);
  const fromEpoch = (t) => isoLocal(t * 1000);
  const splunk = env.source === "splunk", demo = env.source === "demo";
  useEffect(() => { if (demo) demoLiveWindow(globalThis.WEBPRINT_DEMO_DATA || "data/").then(setDemoWin); }, [demo]);
  // "Analyse this IP over a longer window" from Investigate: fill in, scroll to and focus the card
  useEffect(() => {
    const t = focus.target;
    if (!t) return;
    setIps(t.ips || "");
    setTouched(true);
    setEst(null);
    if (t.window && Number.isFinite(t.window.earliest) && Number.isFinite(t.window.latest)) setTwin({ earliest: fromEpoch(t.window.earliest), latest: fromEpoch(t.window.latest) });
    setFocus((f) => ({ ...f, target: null }));
    requestAnimationFrame(() => { card.current?.scrollIntoView?.({ block: "center" }); field.current?.focus(); });
  }, [focus.target?.at]);

  const chk = checkTarget(ips);
  const winOk = demo || !splunk || (toEpoch(twin.latest) > toEpoch(twin.earliest));
  const needFiles = !splunk && !demo;
  const why = !api.has("detect") ? NEEDS_ENGINE : useBaseline && !loaded ? NO_BASELINE : !chk.ok ? (chk.message || "Enter an IP address or a CIDR range")
    : !winOk ? "The window ends before it starts" : needFiles && !files.length ? "Choose the live IR files to analyse" : busy ? "Running" : "";
  const treq = () => ({ purpose: "live", earliest: toEpoch(twin.earliest), latest: toEpoch(twin.latest), extras: true, target: { ips: chk.query } });
  // Estimate is the preflight: the targeted census, the extras census and the memory estimate
  const estimate = async () => {
    const pre = await preflightWindow(api, runOp, treq(), { baseline: useBaseline, params: { target: targetParams(chk.query) } });
    if (pre?.plan) setEst({ ...pre.plan, mem: pre.mem });
  };
  const guardOf = (pre, stopped = false) => ({ kind: useBaseline ? "targeted" : "cold", stopped, mem: pre.mem, plan: pre.plan, window: [toEpoch(twin.earliest), toEpoch(twin.latest)],
    target: chk.ok ? chk.cidrs : null });
  const analyse = async (opts = {}) => {
    if (why) return;
    setGuard(null);
    let plan = null;
    if (splunk && !opts.allow) {
      const pre = await preflightWindow(api, runOp, treq(), { baseline: useBaseline, params: { target: targetParams(chk.query) } });
      if (!pre) return;
      if (pre.mem && (pre.mem.verdict === "block" || pre.mem.overLimit)) { setGuard(guardOf(pre)); return; }
      plan = pre.plan;
    } else if (splunk) plan = opts.plan || null;
    setBusy(true);
    try {
      // the job panel's title and parameters (progress v2); the demo run has page phases
      const params = { source: demo ? "demo" : splunk ? "splunk" : "files", target: targetParams(chk.query), baseline: useBaseline ? "used" : "none", learn: false, detail: true, context: false,
        ...(splunk ? { window: [toEpoch(twin.earliest), toEpoch(twin.latest)] } : demo && demoWin ? { window: demoWin } : {}), ...(needFiles ? { files: files.length } : {}) };
      const phases = demo ? (useBaseline ? ["read", "baseline", "tune", "detect", "restore", "verify"] : ["read", "detect", "restore", "verify"]) : null;
      await runOp("detect", async (signal, track) => {
        let runId, badge = null;
        if (demo) {
          const r = await runDemoTarget(api, globalThis.WEBPRINT_DEMO_DATA || "data/", chk.query, { signal, baseline: useBaseline, phase: track.phase });
          runId = r.run.runId; badge = r.badge;
        } else if (splunk) {
          try {
            runId = (await api.call("detect", { plan: plan || { earliest: toEpoch(twin.earliest), latest: toEpoch(twin.latest) }, learn: false, detail: true, target: { ips: chk.query }, baseline: useBaseline,
              ...(opts.allow ? { allow: opts.allow, keepRuns: 1 } : {}) }, { signal })).runId;
          } catch (e) {
            if (e?.name === "MemoryGuardError") setGuard(guardOf({ mem: e.detail || {}, plan }, e.detail?.code === "mem_watchdog"));
            throw e;
          }
        } else {
          // the File handles themselves (O9): the engine streams them, the page never reads them
          const data = files.map((f) => ({ name: f.name, data: f }));
          runId = (await api.call("detect", { files: data, learn: false, detail: true, target: { ips: chk.query }, baseline: useBaseline }, { signal })).runId;
        }
        const sum = await api.openRun(runId);
        if (badge) setBadge(badge);
        openSummary(sum);
        investigate(chk.query.join(" "));
      }, { params, phases, demo });
      refresh();
    } catch { /* the job panel showed the error */ } finally { setBusy(false); }
  };
  const showErr = touched && !chk.ok && chk.message;
  return (
    <div ref={card} id="wp-target-card" style={{ minWidth: 0 }}>
    <Card title="Analyse one IP" sub={`Score only one address or range (up to 16, comma separated) ${useBaseline ? "against the baseline" : "from the window alone (no comparison with past behaviour)"}. In Splunk only its web traffic is fetched (all of it for an IPv6 target), but the Entra, Defender, Key Vault and Graph logs of the window are fetched whole, because they join by device and identity: use Estimate before a long window. Clusters, campaigns across clients and emerging or vanished archetypes are not evaluated, and the run never learns.`}>
      <div data-testid="target-card">
        <form class="wp-row" style={{ alignItems: "flex-start" }} onSubmit={(e) => { e.preventDefault(); setTouched(true); analyse(); }}>
          <label class="wp-field" style={{ flex: "1 1 220px" }}>IP address or CIDR
            <input ref={field} value={ips} placeholder="203.0.113.150 or 203.0.113.0/24" class="wp-mono" data-testid="target-ips" spellcheck={false} autocomplete="off"
              aria-invalid={showErr ? "true" : "false"} aria-describedby="wp-target-msg"
              onInput={(e) => { setIps(e.currentTarget.value); setEst(null); }} onBlur={() => setTouched(true)} /></label>
          {splunk && <>
            <label class="wp-field">From (UTC)<input type="datetime-local" value={twin.earliest} onInput={(e) => { setTwin({ ...twin, earliest: e.target.value }); setEst(null); }} /></label>
            <label class="wp-field">To (UTC)<input type="datetime-local" value={twin.latest} onInput={(e) => { setTwin({ ...twin, latest: e.target.value }); setEst(null); }} /></label>
          </>}
          {demo && <label class="wp-field">Window (UTC)<input disabled value={demoWin ? `${fromEpoch(demoWin[0]).replace("T", " ")} – ${fromEpoch(demoWin[1]).replace("T", " ")}` : "the demo's live IR"} title="The demo analyses its live IR" style={{ width: "260px" }} /></label>}
          {needFiles && <label class="wp-field">Live IR files<input type="file" multiple data-testid="target-files" onChange={(e) => setFiles([...e.currentTarget.files])} /></label>}
          <label class="wp-check" style={{ alignSelf: "flex-end", paddingBottom: "6px" }} title="A targeted run never learns: it is a question asked of the baseline, not new normal behaviour">
            <input type="checkbox" checked={false} disabled data-testid="target-learn" /> learn</label>
          <label class="wp-check" style={{ alignSelf: "flex-end", paddingBottom: "6px" }} title={useBaselineTitle(loaded, saved)}>
            <input type="checkbox" checked={useBaseline} disabled={!loaded} data-testid="target-baseline"
              onChange={(e) => setUseBaseline(e.currentTarget.checked)} /> Use baseline</label>
        </form>
        <div class="wp-small" id="wp-target-msg" aria-live="polite" style={{ minHeight: "18px", marginTop: "4px" }}>
          {showErr ? <span class="wp-warntext" data-testid="target-error">{chk.message}</span>
            : chk.ok ? <span class="wp-muted">Target: <span class="wp-mono">{chk.cidrs.join(", ")}</span></span> : null}
        </div>
        {!useBaseline && <p class="wp-small wp-muted" data-testid="target-nobaseline" style={{ margin: "4px 0 0" }}>
          {loaded ? "" : useBaselineTitle(false, saved) + " "}Uses the current settings (Front Door, trusted proxies), not the baseline's tuned settings. Only a strong attack match (an attack pattern or a threat indicator) flags a session, so 0 flagged is possible.</p>}
        <div class="wp-row" style={{ marginTop: "6px" }}>
          <button class="wp-btn primary" type="button" data-testid="target-analyse" disabled={!!why} title={why} onClick={() => { setTouched(true); analyse(); }}>Analyse</button>
          {splunk && <button class="wp-btn" type="button" disabled={!api.has("planIr") || !chk.ok || !winOk} title={!chk.ok ? chk.message || "Enter an IP address" : "Count the target's web rows and the extra-source events the run would fetch"} onClick={estimate}>Estimate</button>}
          {busy && <span class="wp-small wp-muted" role="status">Analysing {chk.query.join(", ")}{"…"} <span class="wp-muted">(see the progress panel)</span></span>}
          {!busy && why && why !== chk.message && <span class="wp-small wp-muted">{why}</span>}
        </div>
        {est && <p class="wp-small" data-testid="target-estimate">{targetEstimateText(est, { fmtNum, fmtBytes })}{est.mem ? ` In memory: ${memLine(est.mem)}${est.mem.verdict === "block" || est.mem.overLimit ? " (too large for this tab)" : ""}.` : ""}</p>}
        {guard && <MemoryGuard g={guard} returnTo='[data-testid="target-analyse"]' onClose={() => setGuard(null)}
          onShorten={(w) => { setTwin({ earliest: fromEpoch(w[0]), latest: fromEpoch(w[1]) }); setEst(null); setGuard(null); toast("Window shortened: Analyse again", "info"); }}
          onTarget={() => setGuard(null)}
          onOverride={() => { const p = guard.plan; setGuard(null); analyse({ allow: "override", plan: p }); }} />}
      </div>
    </Card>
    </div>
  );
}

/**
 * The refusal card of a baseline window (design 4.6, 8.3): why nothing was fetched, and the
 * choices (the newest whole days that build, a lower minimum for this page load, the memory
 * budget, a larger Row budget). Non-modal: focus moves to its heading, Escape closes it.
 */
export function RefusalCard({ r, onClose, onDays, onLower, onRaise, onMemory, onSample = null, rows = null }) {
  const head = useRef(null);
  useEffect(() => { head.current?.focus(); }, [r]);
  const a = refusalActions(r, { rows });
  return (
    <div class="wp-memguard wp-refused" role="region" aria-labelledby="wp-refused-h" aria-describedby="wp-refused-why" data-testid="plan-refused" data-code={r.code}
      onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); onClose(); } }}>
      <h3 id="wp-refused-h" tabIndex={-1} ref={head}>{REFUSAL_TITLE[r.code] || "This baseline window cannot be built"}</h3>
      <p id="wp-refused-why" class="wp-small" data-testid="plan-refused-why">{r.text}{r.text && !/\.\s*$/.test(r.text) ? "." : ""} {r.code === "k_underestimated" ? "Nothing was kept."
        : r.code === "mem_finalize" ? "The fetched slices stay stored for a build of the whole window with more memory; a sample cannot reuse them, because its pieces differ." : "Nothing was fetched."}</p>
      <div class="wp-row">
        {a.days && <button class="wp-btn sm primary" type="button" data-testid="refused-days" onClick={() => onDays(a.days)}>Use the newest {a.days} day{a.days === 1 ? "" : "s"}</button>}
        {a.lowerTo && <button class="wp-btn sm" type="button" data-testid="refused-lower" onClick={() => onLower(a.lowerTo)}>Lower the minimum to {String(a.lowerTo)} % (this page only)</button>}
        {a.raise && <button class="wp-btn sm" type="button" data-testid="refused-raise" onClick={() => onRaise(a.raise)}>Raise the Row budget to {fmtNum(a.raise)}</button>}
        {a.sample && onSample && <button class="wp-btn sm primary" type="button" data-testid="refused-sample" onClick={() => onSample(a.sample)}>Build a sample of {fmtNum(a.sample)} rows instead</button>}
        {a.memory && <button class="wp-btn sm" type="button" data-testid="refused-memory" onClick={onMemory}>Memory settings</button>}
        <button class="wp-btn sm" type="button" data-testid="refused-close" onClick={onClose}>Close</button>
      </div>
    </div>
  );
}

/**
 * 0.1.9 (design 9, 14, R19): the offers of the baseline build jobs: Resume a stopped build, Build
 * again one older than a day, Load a finished one whose State is not in this tab, or say that
 * another tab is building it. Numbers, fixed words and the baseline name only.
 */
export function ResumeOffers({ jobs, caches, loadedName, onResume, onLoad, onAgain, onDiscard }) {
  const list = (jobs || []).slice().sort((a, b) => (b.updated || 0) - (a.updated || 0));
  const seen = new Set();
  const offers = [];
  for (const j of list) {
    if (seen.has(j.name)) continue;           // the newest job of each baseline name
    const o = resumeOffer(j, { loadedName, stored: (() => { const c = cacheOf(caches, j.name); return c ? Number(c.slices) || Number(c.cells) || 0 : 0; })() });
    if (!o.action) continue;
    seen.add(j.name);
    offers.push([j, o]);
  }
  if (!offers.length) return null;
  return offers.slice(0, 3).map(([j, o]) => (
    <div key={j.id} class={`wp-banner ${o.action === "busy" || o.action === "load" ? "info" : "warn"}`} role="status" data-testid="baseline-resume" data-action={o.action} style={{ marginTop: "8px" }}>
      <span data-testid="baseline-resume-text">{o.text}</span>
      {o.action === "resume" && <button class="wp-btn sm primary" type="button" data-testid="baseline-resume-go" onClick={() => onResume(j)}>Resume</button>}
      {o.action === "again" && <button class="wp-btn sm primary" type="button" data-testid="baseline-resume-again" onClick={() => onAgain(j)}>Build again</button>}
      {o.action === "load" && <button class="wp-btn sm primary" type="button" data-testid="baseline-resume-load" onClick={() => onLoad(j)}>Load from stored slices</button>}
      {o.action !== "busy" && o.action !== "load" && <button class="wp-btn sm" type="button" data-testid="baseline-resume-discard" onClick={() => onDiscard(j)}>Discard</button>}
    </div>));
}

/**
 * The saved baselines (imported states) and the slice caches (design 14): a "Slice cache" column
 * ("28 slices · 38 MB · kept 41 h more"), Clear cache and Delete (with a confirmation). A cache
 * whose baseline is not saved (a build lives in its tab) has a row of its own.
 */
export function SavedBaselines({ api, baselines, caches, onExport, onClear, onDelete }) {
  const rows = baselines.map((b) => ({ name: b.name || b, saved: b, cache: cacheOf(caches, b.name || b) }));
  for (const c of caches) if (!rows.some((r) => r.cache === c)) rows.push({ name: c.baseline, saved: null, cache: c });
  if (!rows.length) return <p class="wp-small wp-muted">None yet. Build one, or import a state archive (a Python-built baseline works too).</p>;
  return (
    <table class="wp-table" data-testid="baselines-saved"><thead><tr><th>Name</th><th>Version</th><th class="num">Sessions</th><th>Slice cache</th><th><span class="wp-sr-only">Actions</span></th></tr></thead>
      <tbody>{rows.map((r) => <tr key={`${r.name}-${r.saved ? "s" : "c"}`} data-baseline={r.name}>
        <td>{r.name}{r.saved ? "" : <span class="wp-small wp-muted"> (slices only)</span>}</td>
        <td>{r.saved ? r.saved.version || r.saved.current || "\u2013" : "\u2013"}</td><td class="num">{r.saved ? fmtNum(r.saved.sessions) : "\u2013"}</td>
        <td class="wp-small tnum" data-testid="baseline-cache">{cacheCellText(r.cache)}</td>
        <td><div class="wp-row" style={{ gap: "4px", flexWrap: "nowrap" }}>
          {r.saved && <Btn api={api} method="exportState" onClick={() => onExport(r.name)}>Export</Btn>}
          <button class="wp-btn sm" type="button" data-testid="baseline-cache-clear" disabled={!r.cache || !api.has("clear")} title={r.cache ? "Remove the stored slices; the next build fetches the window again" : "No slices are stored"}
            aria-label={`Clear the slice cache of ${r.name}`} onClick={() => onClear(r.cache, r.name)}>Clear cache</button>
          <button class="wp-btn sm danger" type="button" data-testid="baseline-delete" disabled={!api.has("deleteBaseline")} aria-label={`Delete ${r.name}`} onClick={() => onDelete(r.name)}>Delete</button>
        </div></td></tr>)}</tbody></table>
  );
}

export function DataView() {
  const { api, env, runOp, toast, setRun, setBadge, init, logs, run, bumpCtx, analyseTarget, alAsk, setTab } = useContext(Ctx);
  // Splunk context (design ctx 2): skip the ip_intel pre-pass for one run
  const [skipTi, setSkipTi] = useState(false);
  const now = Date.now();
  const hour = 3600e3;
  // 0.1.9 (D8): whole UTC days, so the next day's build reuses the stored slices
  const [bwin, setBwin] = useKept("bwin", (() => { const [a, b] = defaultBaselineWindow(now); return { earliest: isoLocal(a * 1000), latest: isoLocal(b * 1000) }; })());
  const [lwin, setLwin] = useKept("lwin", { earliest: isoLocal(Math.floor(now / hour) * hour - hour), latest: isoLocal(Math.floor(now / hour) * hour) });
  // the Row budget: "" is the default (1,000,000, raised to reach the minimum sample when the
  // window must be sampled; design 3.3); a typed value is clamped to [100 000, rowsMax]
  const [budget, setBudget] = useKept("budget", "");
  const [planKey, setPlanKey] = useKept("planKey", null);
  const [refused, setRefused] = useState(null);      // the refusal card (design 4.6, 8.3)
  const [name, setName] = useKept("name", "default");
  const [learn, setLearn] = useKept("learn", false);
  const [plan, setPlan] = useKept("plan", null);
  const [tune, setTune] = useKept("tune", null);
  const [over, setOver] = useState(false);
  const [guard, setGuard] = useState(null);        // the memory guard's choices (splunk/PERFORMANCE.md "Memory guard")
  const [memWarn, setMemWarn] = useState(null);    // a window near the budget: confirm first
  const [tick, setTick] = useState(0);
  const runs = useAsync(() => api.runs(), [tick]);
  const diag = useAsync(() => (api.has("irDiagnostics") ? api.call("irDiagnostics") : null), [tick]);
  const store = useAsync(() => (api.has("storeStats") ? api.call("storeStats") : null), [tick]);
  const cur = useAsync(() => (api.has("baselineSummary") ? api.call("baselineSummary") : null), [tick]);
  // the Row budget maximum: what the baseline model fits in this tab's memory budget
  const bmem = useAsync(() => (api.has("memEstimate") && env.source === "splunk" ? api.call("memEstimate", { kind: "baseline" }) : null), [tick]);
  const rowsMax = Number(bmem.data?.rowsMax) > 0 ? Number(bmem.data.rowsMax) : null;
  // 0.1.9: a Splunk baseline is built in 6-hour slices (the exact threshold of the sliced model)
  const slicedMode = bmem.data?.mode === "sliced";
  const hint = slicedMode ? slicedBudgetHint(rowsMax, sampleMinPct()) : budgetHint(rowsMax, sampleMinPct());
  const [preview, setPreview] = useKept("preview", null);    // cachePreview of the plan (numbers only)
  // the stored slices and the baseline build jobs (numbers, fixed words and baseline names)
  const bcache = useAsync(() => (api.has("baselineCache") ? api.call("baselineCache") : null), [tick]);
  const [jobsTick, setJobsTick] = useState(0);
  const bjobs = useAsync(() => (api.has("baselineJobs") ? api.call("baselineJobs") : null), [tick, jobsTick]);
  // "being built in another tab" is asked again every 3 s: that tab may stop, and right after a
  // reload the old page's lock can still be held for a moment (the offer then turns to Resume)
  const anyBusy = (bjobs.data || []).some((j) => j.busy);
  useEffect(() => { if (!anyBusy) return undefined; const t = setTimeout(() => setJobsTick((x) => x + 1), 3000); return () => clearTimeout(t); }, [anyBusy, bjobs.data]);
  const [gone, setGone] = useState(() => new Set());        // saved baselines deleted in this tab
  const [confirmDel, setConfirmDel] = useState(null);
  const jobs = init.jobs || [];
  const baselines = init.baselines || [];
  const hasBaseline = cur.data?.version > 0 || baselines.length > 0;
  // loaded in the engine (what a run against the baseline needs): a saved one is not, until Load
  const loaded = cur.data?.version > 0;
  const NO_BASELINE = "Build or import a baseline first";
  const refresh = () => setTick((x) => x + 1);
  const toEpoch = (s) => Math.floor(Date.parse(`${s}:00Z`) / 1000);

  const openSummary = (s) => { setRun(s); refresh(); };
  const job = (label, fn, opts) => runOp(label, fn, opts).then((r) => { refresh(); return r; }, () => null);

  const onFiles = async (fileList) => {
    const files = [...fileList];
    let alOpen = null;                  // one import preview at a time (a single dialog slot)
    for (const f of files) {
      const head = new TextDecoder().decode(new Uint8Array(await f.slice(0, 4096).arrayBuffer()));
      const kind = classifyFile(f.name, head);
      try {
        if (kind === "allowlist") {
          // the same import preview as Settings (Merge by default); nothing changes until Apply
          if (!api.has("allowlistPreview") || !alAsk) throw new Error(`${f.name}: an IP allow-list ${NEEDS_ENGINE.toLowerCase()}`);
          if (alOpen !== null) throw new Error(`${f.name}: not imported. One IP allow-list file at a time: ${alOpen} is open for preview; drop or import ${f.name} after it.`);
          alOpen = f.name;
          alAsk({ kind: "import", src: await importSource(f) });
        } else if (kind === "ctx_input") {
          // "Load context input": a Splunk context input onto the open run (design ctx 2, 6.6)
          if (!run || run.readOnly || !api.has("ctxApply")) throw new Error(`${f.name}: a context input goes onto an open browser-engine run`);
          const text = await f.text();
          const r = await runOp("ctxApply", () => api.call("ctxApply", { runId: run.runId, input: text }));
          for (const w of r?.warnings || []) toast(w, "warn");
          bumpCtx?.();
          toast(`Splunk context from ${f.name} applied to ${run.label || run.runId}`);
        } else if (kind === "report") {
          // the size check first (S6): the text is parsed here, in the tab's shared heap
          const { textBytes } = await importTextSize(f);
          let budget = 2 * 2 ** 30;
          if (api.has("memEstimate")) { try { budget = (await api.call("memEstimate", {})).budget || budget; } catch { /* the default */ } }
          const no = importRefusal(textBytes, budget, f.name);
          if (no) throw new Error(no);
          await runOp("importReport", async () => openSummary(api.openReportText(await readMaybeGzip(f), { label: f.name })));
          toast(`Opened ${f.name} (read-only)`);
        } else if (kind === "state") {
          if (!api.has("importState")) throw new Error(`${f.name}: importing a state ${NEEDS_ENGINE.toLowerCase()}`);
          const data = await f.arrayBuffer();
          await job("importState", () => api.call("importState", { baseline: name, data }, { transfer: [data] }));
          setGone((g) => (g.has(name) ? new Set([...g].filter((x) => x !== name)) : g));
          toast(`Imported ${f.name} as baseline ${name}`);
        } else if (kind === "config") {
          if (!api.has("setConfig")) throw new Error(`${f.name}: ${NEEDS_ENGINE}`);
          await api.call("setConfig", { config: JSON.parse(await f.text()) });
          toast(`Configuration from ${f.name} applied`);
        } else if (kind === "ir") {
          if (!api.has("importFiles")) throw new Error(`${f.name}: analysing IR files ${NEEDS_ENGINE.toLowerCase()}`);
          const data = await f.arrayBuffer();
          await job("importFiles", () => api.call("importFiles", { files: [{ name: f.name, data }] }, { transfer: [data] }));
        } else throw new Error(`${f.name}: not an IR, report, state, config or allow-list file (name contains allowlist or whitelist)`);
      } catch (e) { toast(e.message, "error"); }
    }
  };

  const demo = () => job("demo", async (signal, track) => {
    const base = globalThis.WEBPRINT_DEMO_DATA || "data/";
    const r = await runDemo(api, base, { signal, phase: track.phase });
    setBadge(r.badge);
    openSummary(r.summary);
  }, { params: { source: "demo" }, phases: ["read", "baseline", "tune", "detect", "verify"] });

  // the second demo report (design 0.1.7 D6): a synthetic Application Gateway estate with ARTEX marks
  const demoAgw = () => job("demo", async (signal, track) => {
    const base = `${globalThis.WEBPRINT_DEMO_DATA || "data/"}agw/`;
    const r = await runDemoScenario(api, base, { signal, phase: track.phase });
    setBadge(r.badge);
    openSummary(r.summary);
  }, { params: { source: "demo" }, phases: ["read", "baseline", "tune", "detect", "restore", "verify"] });

  const bw = () => [toEpoch(bwin.earliest), toEpoch(bwin.latest)];
  // the budget's inputs of a baseline request: the typed Row budget or the default, and the
  // minimum sample fraction of Settings (a number; design 8.4)
  const budgetReq = () => { const n = clampBudget(budget, rowsMax); return n === null ? { budgetSource: "default" } : { budgetRows: n, budgetSource: "user" }; };
  const reqKey = () => JSON.stringify([bw(), budgetReq(), sampleMinPct()]);
  const showRefusal = (r, w = bw()) => setRefused(r ? { ...r, window: w } : null);
  const doPlan = () => { const key = reqKey(); setRefused(null); return job("planIr", async (signal) => {
    const p = await api.call("planIr", { purpose: "baseline", earliest: bw()[0], latest: bw()[1], ...budgetReq(), minPct: sampleMinPct(), extras: true }, { signal });
    setPlan(p); setPlanKey(key); setPreview(null);
    showRefusal(refusalOf(p));
    // the slices this browser holds for the window (design 14); a failed preview shows nothing
    if (!p.refused && p.cells?.length && api.has("cachePreview")) setPreview(await api.call("cachePreview", { plan: p, name }, { signal }).catch(() => null));
  }, { params: { source: "splunk", window: bw(), budgetRows: budgetReq().budgetRows } }); };
  const build = (mode) => {
    const same = plan && planKey === reqKey() && !plan.refused;
    setRefused(null);
    return runOp("buildBaseline", (signal) => api.call("buildBaseline", { plan: same ? plan : { earliest: bw()[0], latest: bw()[1], ...budgetReq() }, name, mode, minPct: sampleMinPct() }, { signal }),
      { params: { source: "splunk", mode, baselineName: name, window: bw(), budgetRows: budgetReq().budgetRows } })
      .then((r) => { refresh(); return r; }, (e) => { showRefusal(refusalOf(e)); refresh(); return null; });
  };
  // 0.1.9 (design 9, 14): Resume a stopped build, or Load a finished one from its stored slices
  const resumeBuild = (j, { load = false } = {}) => runOp("resume", (signal) => api.call("resume", { jobId: j.id }, { signal }),
    { params: { source: "splunk", baselineName: j.name, load, mode: "replace" } })
    .then((r) => { refresh(); return r; }, (e) => { showRefusal(refusalOf(e)); refresh(); return null; });
  const buildAgain = (j) => {
    // past RESUME_MAX_S: a new plan over the job's window; the stored slices are reused
    const a = j.window || null;
    if (a) { setBwin({ earliest: isoLocal(a[0] * 1000), latest: isoLocal(a[1] * 1000) }); setPlan(null); }
    setName(j.name || name);
    return runOp("buildBaseline", (signal) => api.call("buildBaseline", { plan: { earliest: a ? a[0] : bw()[0], latest: a ? a[1] : bw()[1], budgetSource: "default" }, name: j.name || name, mode: "replace", minPct: sampleMinPct() }, { signal }),
      { params: { source: "splunk", mode: "replace", baselineName: j.name || name, window: a || bw() } })
      .then((r) => { job("discard", () => api.call("discard", { jobId: j.id })); return r; }, (e) => { showRefusal(refusalOf(e)); refresh(); return null; });
  };
  const discardJob = (j) => job("discard", () => api.call("discard", { jobId: j.id }));
  const clearCache = (c, label) => job("clear", async () => { await api.call("clear", { scope: "blcache", baseline: c.baseline }); toast(`Cleared the stored slices of ${label}`, "info"); });
  const deleteBaseline = (nm) => job("deleteBaseline", async () => {
    const r = await api.call("deleteBaseline", { name: nm });
    setGone((g) => new Set([...g, nm]));
    toast(`Deleted the saved baseline ${nm}${r?.caches ? " and its stored slices" : ""}${cur.data?.name === nm && cur.data?.version > 0 ? "; the baseline in use in this tab is kept" : ""}`, "info");
  });
  const lw = () => [toEpoch(lwin.earliest), toEpoch(lwin.latest)];
  const runDetect = (plan, { allow = null, keepRuns = null, detail = true } = {}) => job("detect", async (signal) => {
    // inside Splunk the engine adds the Splunk context when Settings turned it on (a learning run never does)
    const context = env.inSplunk && !learn ? { live: true, skipTi } : null;
    try {
      const r = await api.call("detect", { plan: plan || { earliest: lw()[0], latest: lw()[1] }, learn, detail, baseline: name, ...(context ? { context } : {}),
        ...(allow ? { allow } : {}), ...(keepRuns ? { keepRuns } : {}) }, { signal });
      openSummary(await api.openRun(r.runId));
    } catch (e) {
      // refused before the fetch, or stopped by the watchdog: the choices, filled in with what was counted
      if (e?.name === "MemoryGuardError") setGuard({ kind: "full", stopped: e.detail?.code === "mem_watchdog", mem: e.detail || {}, plan: plan?.slices ? plan : null, window: lw() });
      throw e;
    }
  }, { params: { source: "splunk", window: lw(), target: null, baseline: null, learn, detail, context: !!(env.inSplunk && !learn), ...(allow ? { allow } : {}) } });
  // the memory guard's Split option: consecutive runs, learn off (the baseline is the same for
  // each), each planned and analysed in turn; earlier parts go to browser storage (O8) or, without
  // it, each report is downloaded as it finishes. One job, one phase per part.
  const runSplit = (parts, { download: dl = false } = {}) => {
    const ids = parts.map((w, i) => `Part ${i + 1} of ${parts.length}: ${fmtTime(w[0])} \u2013 ${fmtTime(w[1])}`);
    return job("detect", async (signal, track) => {
      const context = env.inSplunk ? { live: true, skipTi } : null;
      let last = null;
      for (let i = 0; i < parts.length; i++) {
        track.phase(ids[i]);
        const [a, b] = parts[i];
        const p = await api.call("planIr", { purpose: "live", earliest: a, latest: b, extras: true }, { signal });
        try {
          last = await api.call("detect", { plan: p, learn: false, detail: true, baseline: name, ...(context ? { context } : {}) }, { signal });
        } catch (e) {
          if (e?.name === "MemoryGuardError") setGuard({ kind: "full", stopped: e.detail?.code === "mem_watchdog", mem: e.detail || {}, plan: p, window: [a, b] });
          throw e;
        }
        if (dl) {
          const r = await api.call("exportRun", { runId: last.runId, format: "json", as: "blob" }, { signal });
          download(exportName(r.name.replace(/\.json$/, `.part${i + 1}of${parts.length}.json`), last.sampling), r.blob ?? r.text, r.mime);
        }
      }
      if (last) openSummary(await api.openRun(last.runId));
      toast(`Analysed the window in ${parts.length} parts: the runs are in the Runs list`, "info");
    }, { params: { source: "splunk", window: lw(), target: null, baseline: null, learn: false, detail: true, context: !!env.inSplunk }, phases: ids });
  };
  // the memory guard's Sample option (opt-in): the window planned within the row budget as whole
  // time blocks, run with allow "sample" (the report carries report.sampling; a banner shows it)
  const runSample = (smp) => job("detect", async (signal) => {
    const p = await api.call("planIr", { purpose: "live", earliest: lw()[0], latest: lw()[1], extras: true, budgetRows: smp.budgetRows }, { signal });
    const context = env.inSplunk ? { live: true, skipTi } : null;
    try {
      const r = await api.call("detect", { plan: p, learn: false, detail: true, baseline: name, allow: "sample", ...(context ? { context } : {}) }, { signal });
      openSummary(await api.openRun(r.runId));
    } catch (e) {
      if (e?.name === "MemoryGuardError") setGuard({ kind: "full", stopped: e.detail?.code === "mem_watchdog", mem: e.detail || {}, plan: p, window: lw() });
      throw e;
    }
  }, { params: { source: "splunk", window: lw(), target: null, baseline: null, learn: false, detail: true, context: !!env.inSplunk, allow: "sample", budgetRows: smp.budgetRows } });
  // Analyse: the preflight first (Splunk), then the run, a confirmation (warn) or the choices (block)
  const detect = async () => {
    setGuard(null); setMemWarn(null);
    if (env.source !== "splunk") return runDetect(null);
    const pre = await preflightWindow(api, runOp, { purpose: "live", earliest: lw()[0], latest: lw()[1], extras: true }, { learn });
    if (!pre) return null;
    if (!pre.mem) return runDetect(null);
    if (pre.mem.verdict === "block" || pre.mem.overLimit) { setGuard({ kind: "full", mem: pre.mem, plan: pre.plan, window: lw() }); return null; }
    if (pre.mem.verdict === "warn") { setMemWarn(pre); return null; }
    return runDetect(pre.plan);
  };
  const doTune = (apply) => job("tune", async (signal) => setTune(await api.call("tune", { apply }, { signal })));
  // the export side of the Source card's import: a report file opens again here (read-only)
  const exportRunFile = (runId, format) => job("exportRun", async () => {
    const r = await api.exportRunById(runId, { format });
    const smp = run?.runId === runId ? run.sampling : null;
    download(exportName(r.name, smp), r.blob ?? r.text ?? new Uint8Array(r.data), r.mime);
    toast(`Exported ${exportName(r.name, smp)}`);
  });
  const exportState = (b) => job("exportState", async (signal) => { const r = await api.call("exportState", { baseline: b }, { signal }); download(exportName(r.name), new Uint8Array(r.data), "application/gzip"); });

  return (
    <div class="wp-grid cols-2">
      <Card title="Source" sub={env.source === "splunk" ? "Rows come from Splunk through the app's search macros; each window is pulled in time slices." : env.source === "demo" ? "The demo reads static IR files of a synthetic estate." : "Drop IR files, a report or a state archive."}>
        {env.source === "splunk" && <p class="wp-small">The searches use the <span class="wp-mono">webprint_index</span> and <span class="wp-mono">webprint_sourcetype</span> macros (defaults: <span class="wp-mono">index=azure</span>, <span class="wp-mono">sourcetype=mscs:azure:eventhub</span>).{" "}
          <a class="wp-link" href={`${env.root}/${env.locale}/manager/${env.app}/admin/macros`} target="_blank" rel="noopener">Edit the macros</a>.</p>}
        <div class={`wp-drop${over ? " over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); onFiles(e.dataTransfer.files); }}>
          Drop IR files (<span class="wp-mono">.wpir.csv.gz</span>), a report (<span class="wp-mono">.json</span>, <span class="wp-mono">.json.gz</span>, results <span class="wp-mono">.jsonl</span>), a state archive (<span class="wp-mono">.tar.gz</span>), a config or an IP allow-list (a <span class="wp-mono">.csv</span>, <span class="wp-mono">.txt</span> or <span class="wp-mono">.json</span> whose name contains allowlist) here, or{" "}
          <label class="wp-link" style={{ cursor: "pointer", position: "relative" }}>choose files<input type="file" multiple class="wp-sr-only" onChange={(e) => onFiles(e.target.files)} data-testid="file-input" /></label>.
        </div>
        <div class="wp-row" style={{ marginTop: "10px", alignItems: "center" }} data-testid="export-open">
          <span class="wp-small">{run ? <>Export the open run, <b>{run.label || run.runId}</b>:</> : <span class="wp-muted">Export: open or run an analysis first. Baselines export from the Baseline card.</span>}</span>
          <button class="wp-btn sm" type="button" disabled={!run} data-testid="export-report-json" title="The whole report; drop it here again to reopen it" onClick={() => exportRunFile(run.runId, "json")}>Report JSON</button>
          <button class="wp-btn sm" type="button" disabled={!run} data-testid="export-report-jsonl" title="One result per line" onClick={() => exportRunFile(run.runId, "jsonl")}>Results JSONL</button>
          <button class="wp-btn sm" type="button" disabled={!run} data-testid="export-report-csv" title="The anomalies table" onClick={() => exportRunFile(run.runId, "csv")}>CSV</button>
        </div>
        {env.source === "demo" && <div class="wp-row" style={{ marginTop: "10px" }}><button class="wp-btn primary" type="button" onClick={demo}>Run the demo again</button>
          <button class="wp-btn" type="button" data-testid="demo-agw" onClick={demoAgw} title="A synthetic Application Gateway estate (contoso, documentation addresses) with ARTEX worker IDs and self-naming tokens: the Workers view and the AGW labels. Your configuration and baseline are kept aside and put back.">Run the AGW + ARTEX demo</button></div>}
      </Card>

      <Card title="Baseline" sub={env.source === "splunk" ? "Normal behaviour, learned from a long window, built in 6-hour slices that give the same result as one piece. A window larger than this tab holds is sampled as whole time blocks within the row budget; a session running past a block's edge is cut there."
        : "Normal behaviour, learned from a long window. Large windows are sampled as whole time blocks within the row budget; a session running past a block's edge is cut there."}>
        <div class="wp-row">
          <label class="wp-field">Name<input value={name} data-testid="base-name" onInput={(e) => setName(e.target.value.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64))} /></label>
          <label class="wp-field">From (UTC)<input type="datetime-local" data-testid="base-earliest" value={bwin.earliest} onInput={(e) => setBwin({ ...bwin, earliest: e.target.value })} /></label>
          <label class="wp-field">To (UTC)<input type="datetime-local" data-testid="base-latest" value={bwin.latest} onInput={(e) => setBwin({ ...bwin, latest: e.target.value })} /></label>
          <label class="wp-field">Row budget<input type="number" min="100000" step="100000" max={rowsMax ?? undefined} value={budget} placeholder={hint.placeholder} style={{ minWidth: "12.5em" }}
            data-testid="row-budget-input" aria-describedby="wp-row-budget-hint" onInput={(e) => setBudget(e.currentTarget.value)}
            onChange={(e) => { const n = clampBudget(e.currentTarget.value, rowsMax); setBudget(n === null ? "" : String(n)); }} /></label>
        </div>
        {env.source === "splunk" && <p class="wp-small wp-muted" id="wp-row-budget-hint" data-testid="row-budget">
          {hint.text}</p>}
        {env.source === "splunk" && sinceText(toEpoch(bwin.earliest)) && <p class="wp-small wp-muted" data-testid="base-window-since" style={{ marginTop: 0 }}>
          The window starts {sinceText(toEpoch(bwin.earliest)).replace(/^since /, "at ")}: whole UTC days, so the next day's build fetches only the new slices.</p>}
        {env.source === "splunk" && <ResumeOffers jobs={bjobs.data} caches={bcache.data?.caches} loadedName={loaded ? cur.data?.name : null}
          onResume={(j) => resumeBuild(j)} onLoad={(j) => resumeBuild(j, { load: true })} onAgain={buildAgain} onDiscard={discardJob} />}
        <div class="wp-row">
          <Btn api={api} method="planIr" onClick={doPlan} testid="base-plan">Plan</Btn>
          <Btn api={api} method="buildBaseline" primary onClick={() => build("replace")} testid="base-build">Build</Btn>
          <Btn api={api} method="buildBaseline" disabled={!hasBaseline || !!cur.data?.sampling} disabledTitle={cur.data?.sampling ? "Append is not available for a sampled baseline; rebuild the window" : NO_BASELINE} onClick={() => build("append")}>Append</Btn>
        </div>
        {refused && <RefusalCard r={refused} onClose={() => setRefused(null)} onDays={(n) => { const w = refused.window; setRefused(null); setBwin({ earliest: isoLocal((w[1] - n * 86400) * 1000), latest: isoLocal(w[1] * 1000) }); setPlan(null); }}
          onLower={(pct) => { setSessionSampleMin(pct); setRefused(null); toast(`The minimum sample is ${pct} % until the page is reloaded; Settings keeps its own value`, "info"); doPlan(); }}
          onRaise={(n) => { setBudget(String(n)); setRefused(null); }} onMemory={() => setTab("settings")}
          rows={plan?.totalRows ?? null} onSample={(n) => { setBudget(String(n)); setRefused(null); setPlan(null); toast(`Row budget set to ${fmtNum(n)}: Plan or Build samples the window`, "info"); }} />}
        {plan && !plan.refused && <div class="wp-small" style={{ marginTop: "8px" }} data-testid="plan">
          {plan.totalRows !== undefined ? <span data-testid="plan-text">{planText(plan)} </span> : null}
          {plan.cells?.length > 0 && <span data-testid="plan-sliced">{slicedPlanText(plan, preview, { secure: init.caps?.secure !== false })} </span>}
          About {fmtNum(plan.fetchEstRows ?? plan.estRows ?? plan.estimates?.rows)} rows{plan.estBytes ?? plan.estimates?.bytes ? ` and ${fmtBytes(plan.estBytes ?? plan.estimates?.bytes)}` : ""} to transfer in {fmtNum(plan.slices?.length ?? 0)} {plan.cells?.length ? "search" : "slice"}{plan.slices?.length === 1 ? "" : plan.cells?.length ? "es" : "s"}{plan.cells?.length && preview?.stored > 0 ? " at most" : ""}.
          {quotaLine(plan.quota) && <div class="wp-muted" data-testid="plan-quota">{quotaLine(plan.quota)}</div>}
          <div style={{ display: "flex", height: "14px", marginTop: "6px", background: "var(--surface-3)", borderRadius: "3px", position: "relative" }}>
            {(plan.blocks || []).map((b, i) => { const w0 = toEpoch(bwin.earliest), w1 = toEpoch(bwin.latest), s = (b.earliest ?? b[0]), e = (b.latest ?? b[1]);
              return <i key={i} title={`${fmtTime(s)} \u2192 ${fmtTime(e)}`} style={{ position: "absolute", left: `${(100 * (s - w0)) / (w1 - w0)}%`, width: `${Math.max(0.3, (100 * (e - s)) / (w1 - w0))}%`, top: 0, bottom: 0, background: "var(--accent)" }} />; })}
          </div>
        </div>}
        {cur.data?.version > 0 && <p class="wp-small" data-testid="current-baseline">Baseline in use: <b>{cur.data.name}</b> (version {cur.data.version}, {fmtNum(cur.data.rows)} sessions{cur.data.outlier_threshold !== null ? `, OUTLIER threshold ${fmtScore(cur.data.outlier_threshold)}` : ""}). It lives in this tab until you export it.
          {cur.data.sampling && <> <SampledBadge sampling={cur.data.sampling} where="card" testid="baseline-card-sampled" /></>}
          {builtText(cur.data.built, cur.data.sampling) && <span data-testid="baseline-built"> {builtText(cur.data.built, cur.data.sampling)}</span>}
          {gone.has(cur.data.name) && <span data-testid="baseline-slices-deleted"> Its stored slices were deleted.</span>}</p>}
        {cur.data?.sampling && <details class="wp-small" data-testid="baseline-cli"><summary>Python: the same sampled baseline with the CLI</summary>
          <pre class="wp-pre" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all", maxHeight: "160px", overflow: "auto" }}>{baselineCliText(cur.data.sampling)}</pre></details>}
        <h3>Baselines saved in this browser</h3>
        <SavedBaselines api={api} baselines={baselines.filter((b) => !gone.has(b.name || b))} caches={bcache.data?.caches || []}
          onExport={exportState} onClear={clearCache} onDelete={(nm) => setConfirmDel(nm)} />
        {confirmDel && <Modal title="Delete baseline" testid="baseline-delete-dialog" onClose={() => setConfirmDel(null)}
          returnTo={() => [...document.querySelectorAll('[data-testid="baselines-saved"] tr')].find((r) => r.dataset.baseline === confirmDel)?.querySelector('[data-testid="baseline-delete"]') || null}>
          <p class="wp-small">Delete the saved baseline <b>{confirmDel}</b> and its stored slices? The slices hold the window's addresses; they are removed from this browser now.
            {cur.data?.name === confirmDel && cur.data?.version > 0 ? " The baseline in use in this tab is kept until the tab is closed." : ""}</p>
          <div class="wp-row">
            <button class="wp-btn danger" type="button" data-testid="baseline-delete-confirm" onClick={() => { const nm = confirmDel; setConfirmDel(null); deleteBaseline(nm); }}>Delete</button>
            <button class="wp-btn" type="button" data-testid="baseline-delete-cancel" onClick={() => setConfirmDel(null)}>Cancel</button>
          </div>
        </Modal>}
      </Card>

      <Card title="Analyse" sub="Score a live window against the baseline. Learn adds the window to the baseline afterwards; re-score never learns.">
        <div class="wp-row">
          <label class="wp-field">From (UTC)<input type="datetime-local" data-testid="live-earliest" value={lwin.earliest} onInput={(e) => setLwin({ ...lwin, earliest: e.target.value })} /></label>
          <label class="wp-field">To (UTC)<input type="datetime-local" data-testid="live-latest" value={lwin.latest} onInput={(e) => setLwin({ ...lwin, latest: e.target.value })} /></label>
          <label class="wp-check"><input type="checkbox" checked={learn} onChange={(e) => setLearn(e.target.checked)} /> learn</label>
          {env.inSplunk && <label class="wp-check" title="Run without the Splunk ip_intel pre-pass: WEB-031 uses the static threat_ips list only"><input type="checkbox" checked={skipTi} onChange={(e) => setSkipTi(e.target.checked)} data-testid="ctx-skip-ti" /> skip Splunk TI for this run</label>}
        </div>
        <div class="wp-row">
          <Btn api={api} method="detect" primary={hasBaseline} disabled={!hasBaseline} disabledTitle={NO_BASELINE} onClick={detect} testid="live-analyse">Analyse</Btn>
          <Btn api={api} method="tune" disabled={!hasBaseline} disabledTitle={NO_BASELINE} onClick={() => doTune(false)}>Tune</Btn>
          <Btn api={api} method="tune" disabled={!tune} disabledTitle="Run Tune first" onClick={() => doTune(true)}>Apply suggested threshold</Btn>
        </div>
        {!hasBaseline && api.has("detect") && <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }}>Build a baseline (or import a state archive) first; Analyse scores a window against it.</p>}
        {memWarn && <div class="wp-banner warn" role="alert" data-testid="mem-warn" style={{ marginTop: "8px" }}>
          <span>This window needs {memLine(memWarn.mem)} ({fmtNum(memWarn.mem.liveRows)} rows). Earlier runs are released to make room (kept in this browser's storage when it has room); export the ones you want to keep.</span>
          <button class="wp-btn sm primary" type="button" data-testid="mem-warn-run" onClick={() => { const p = memWarn.plan; setMemWarn(null); runDetect(p, { keepRuns: 1 }); }}>Analyse</button>
          <button class="wp-btn sm" type="button" onClick={() => setMemWarn(null)}>Cancel</button></div>}
        {guard && <MemoryGuard g={guard} baseSampling={cur.data?.sampling || null} returnTo='[data-testid="live-analyse"]' onClose={() => setGuard(null)}
          onShorten={(w) => { setLwin({ earliest: isoLocal(w[0] * 1000), latest: isoLocal(w[1] * 1000) }); setGuard(null); toast("Window shortened: Analyse again", "info"); }}
          onTarget={(w) => { setGuard(null); analyseTarget?.("", { earliest: w[0], latest: w[1] }); }}
          onOverride={() => { const p = guard.plan; setGuard(null); runDetect(p, { allow: "override", keepRuns: 1 }); }}
          onSplit={(parts, o) => { setGuard(null); runSplit(parts, o); }}
          onSample={(smp) => { setGuard(null); runSample(smp); }}
          onDetailOff={() => { const p = guard.plan; setGuard(null); runDetect(p, { detail: false }); }} />}
        {tune && <div style={{ marginTop: "8px" }}>
          <p class="wp-small">Leave-one-out similarity of {fmtNum(tune.sessions)} baseline sessions: p0.5 {fmtScore(tune.loo_p0_5)}, p1 {fmtScore(tune.loo_p1)}, p5 {fmtScore(tune.loo_p5)}, p50 {fmtScore(tune.loo_p50)}.
            Suggested OUTLIER threshold <b>{fmtScore(tune.suggested_outlier_threshold)}</b>.{tune.note ? ` ${tune.note}` : ""}</p>
          {tune.hist && <Chart option={binsOption({ hist: tune.hist, xName: "leave-one-out similarity", line: tune.suggested_outlier_threshold })} height={200} label="Leave-one-out similarities" />}
        </div>}
      </Card>

      <TargetCard loaded={loaded} saved={baselines.length > 0} NO_BASELINE={NO_BASELINE} refresh={refresh} openSummary={openSummary} />

      <Card title="Jobs" sub={`A baseline build resumes after a reload, a time-out or a network failure: finished slices are kept in this browser for ${Number(bcache.data?.ttlH ?? 48) > 0 ? `${fmtNum(bcache.data?.ttlH ?? 48)} h` : "the build only"} (Settings). Other jobs checkpoint after every step; a build or an analysis pauses while the tab sleeps and carries on when it wakes.`}>
        {(() => {
          // unfinished jobs: baseline builds with their slices (R19: not while another tab builds it)
          const bj = new Map((bjobs.data || []).map((x) => [x.id, x]));
          const rows = jobs.filter((j) => !gone.has(j.id) && (j.kind !== "baseline" || (bj.has(j.id) && bj.get(j.id).status !== "done")));
          return rows.length ? rows.map((j) => { const b = bj.get(j.id);
            return <div class="wp-row" key={j.id} data-testid="job-row">
              <span class="wp-mono">{j.id}</span><span class="wp-small wp-muted">{j.kind === "baseline" ? `baseline "${b?.name || "baseline"}" \u00b7 ${jobCellsText(b)}` : `${j.kind} \u00b7 ${fmtNum((j.steps || []).filter((s) => s.done).length)} of ${fmtNum((j.steps || []).length)} steps`}</span>
              {b?.busy ? <span class="wp-small wp-muted" data-testid="job-busy">Being built in another tab</span>
                : <Btn api={api} method="resume" onClick={() => (j.kind === "baseline" ? resumeBuild(b) : job("resume", () => api.call("resume", { jobId: j.id })))}>Resume</Btn>}
              <button class="wp-btn" type="button" disabled={!!b?.busy} onClick={() => { setGone((g) => new Set([...g, j.id])); discardJob(j); }}>Discard</button>
            </div>; }) : <p class="wp-small wp-muted">No unfinished jobs.</p>;
        })()}
        <details class="wp-details"><summary>Engine log ({fmtNum(logs.current.length)})</summary>
          <pre class="wp-pre">{logs.current.slice(-60).map((l) => `${new Date(l.at).toISOString().slice(11, 19)} ${l.level || "info"} ${l.message}`).join("\n") || "\u2013"}</pre></details>
      </Card>

      <Card title="Runs" sub="Analyses in this browser and reports opened in this tab. Click a run to open it; Export saves its report JSON, which opens again from the Source card.">
        <ErrorNote error={runs.error} />
        {runs.data?.length ? <VirtualTable rows={runs.data} rowKey={(r) => r.runId} height={Math.min(260, 30 * (runs.data.length + 1) + 2)} label="Runs"
          onRowClick={(r) => api.openRun(r.runId).then(openSummary, (e) => toast(e.message, "error"))} columns={[
            { key: "label", label: "Run", width: 200, render: (r) => `${r.label || r.runId}${r.released ? (r.spilled ? " (stored)" : " (released)") : ""}`,
              title: (r) => (r.released ? `${r.runId}: ${r.spilled ? "kept in this browser's storage to free memory; opened from there" : "released to free memory; run it again"}` : r.runId) }, { key: "source", label: "From", width: 80, render: (r) => r.source || "engine" },
            { key: "export", label: "Export", width: 76, render: (r) => (r.released && !r.spilled
              ? <span class="wp-small wp-muted" title="Released to free memory; run it again to export it">\u2013</span>
              : <button class="wp-btn sm" type="button" data-testid="run-export" aria-label={`Export ${r.label || r.runId} as report JSON`}
                  onClick={(e) => { e.stopPropagation(); exportRunFile(r.runId, "json"); }} onKeyDown={(e) => e.stopPropagation()}>JSON</button>) },
            { key: "sessions", label: "Sessions", width: 80, num: true, render: (r) => fmtNum(r.sessions) },
            { key: "anomalies", label: "Anomalies", width: 84, num: true, render: (r) => fmtNum(r.anomalies) },
            { key: "window", label: "Window (UTC)", width: 190, grow: true, render: (r) => (r.window ? `${shortTs(r.window.start)} \u2013 ${shortTs(r.window.end)}` : "\u2013"),
              title: (r) => (r.window ? `${r.window.start} \u2013 ${r.window.end}` : "") }]} />
          : <p class="wp-small wp-muted">No runs yet.</p>}
      </Card>

      <Card title="IR diagnostics" sub="Rows per category and the fill rate of every slot. A slot empty in all of a category's rows usually means a field spelling the IR does not list.">
        {!api.has("irDiagnostics") ? <p class="wp-small wp-muted">{NEEDS_ENGINE}</p> : diag.data ? <table class="wp-table">
          <thead><tr><th>Category</th><th class="num">Rows</th><th>Empty slots</th><th>Rejected</th></tr></thead>
          <tbody>{Object.entries(diag.data.categories || diag.data).map(([cat, d]) => <tr key={cat}><td>{cat}</td><td class="num">{fmtNum(d.rows)}</td>
            <td class="wp-small">{Object.entries(d.fill || {}).filter(([, v]) => v === 0).map(([k]) => k).join(", ") || "none"}</td>
            <td class="wp-small">{Object.entries(d.rejected || {}).map(([k, v]) => `${k} ${v}`).join(", ") || "none"}</td></tr>)}</tbody></table>
          : <p class="wp-small wp-muted">No IR read yet.</p>}
      </Card>

      <Card title="Vector store" sub="The baseline's session vectors.">
        {!api.has("storeStats") ? <p class="wp-small wp-muted">{NEEDS_ENGINE}</p> : store.data ? <dl class="wp-kv">
          <dt>Rows</dt><dd>{fmtNum(store.data.rows)}</dd><dt>Unique rows</dt><dd>{fmtNum(store.data.unique)}</dd><dt>Non-zeros</dt><dd>{fmtNum(store.data.nnz)}</dd>
          <dt>Segments</dt><dd>{fmtNum(store.data.segments)}</dd><dt>Bytes</dt><dd>{fmtBytes(store.data.bytes)}</dd>
          {store.data.postings && <><dt>Longest postings</dt><dd class="wp-small">{store.data.postings.slice(0, 10).map((p) => `${p[0]}: ${p[1]}`).join(", ")}</dd></>}
        </dl> : <p class="wp-small wp-muted">No baseline loaded.</p>}
      </Card>
    </div>
  );
}
