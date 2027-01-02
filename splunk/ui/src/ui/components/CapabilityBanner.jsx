// Banners under the header (DESIGN.md 13): Edge enhanced security mode (JIT off), insecure page,
// memory-only storage, no GPU adapter, a lost GPU device, a job to resume after a discarded tab,
// a sampled run, and (0.1.8) a sampled baseline (not dismissible).
import { useEffect, useState } from "preact/hooks";
import { capabilityNotes } from "../../app/esm.js";

/** All notes for the current state; pure, so it is tested without a DOM. */
export function bannerNotes({ caps, storage, ladder, jobs = [], wasDiscarded = false, gpuLost = null, readOnlyRun = false, crashed = null, sampled = null, baseSampled = null }) {
  const out = capabilityNotes(caps, storage);
  // 0.1.8 (design 8.1): a sampled baseline is named on every view and cannot be dismissed
  if (baseSampled) out.push({ id: "baseline-sampled", level: "warn", text: baseSampled, fixed: true });
  // a sampled run (report.sampling): shown while it is the open run, never remembered as dismissed
  if (sampled) out.push({ id: "sampled", level: "warn", text: sampled });
  // the breadcrumb of a job that never ended (splunk/PERFORMANCE.md "Memory guard"): counters only
  if (crashed) out.push({ id: "crashed", level: "warn", text: crashed, action: { label: "Open Data", tab: "data" } });
  if (gpuLost) out.push({ id: "gpulost", level: "warn", text: `The GPU device was lost (${gpuLost}); webprint continues on the next rung with identical results.` });
  if (caps && caps.secure && caps.gpu === null && ladder && !ladder.available?.gpu) {
    out.push({ id: "nogpu", level: "info", text: "No GPU acceleration here (virtual desktop or policy): same results, large analyses run slower." });
  }
  if (caps && caps.wasmCompileAllowed === false) {
    out.push({ id: "csp", level: "info", text: "The page's Content-Security-Policy blocks WebAssembly, so the JavaScript kernels are used (same results, slower)." });
  }
  if (jobs.length) {
    // 0.1.9 (design 14): baseline builds are counted on their own (their stored slices are reused)
    const nb = jobs.filter((j) => j?.kind === "baseline").length;
    const what = nb === jobs.length ? `${nb} baseline build${nb === 1 ? "" : "s"}` : `${jobs.length} unfinished job${jobs.length === 1 ? "" : "s"}${nb ? ` (${nb} baseline build${nb === 1 ? "" : "s"})` : ""}`;
    out.push({ id: "resume", level: "info", text: `${wasDiscarded ? "The browser discarded this tab while it was sleeping. " : ""}${what} can be resumed on the Data tab${nb ? ": finished slices are fetched again only if they changed" : ""}.` });
  }
  if (readOnlyRun) out.push({ id: "readonly", level: "info", text: "Imported report: read-only, answered from the report file, not a baseline in this browser." });
  return out;
}

// Dismissed info notes stay dismissed (per browser profile); warnings and errors come back each load.
const STORE = "webprint:banners";
const keyOf = (n, runKey) => (n.id === "readonly" ? `readonly:${runKey}` : n.id);
// a dismissal for this page load: the sampled-run note is closed for that run only, and opens
// again on the next run (another sampled run, or the same one opened again)
export const closeKey = (n, runKey) => (n.id === "sampled" ? `sampled:${runKey}` : keyOf(n, runKey));
function loadDismissed() {
  try { return new Set(JSON.parse(localStorage.getItem(STORE) || "[]")); } catch { return new Set(); }
}

export function CapabilityBanner({ notes, onAction, runKey = "", onDismiss = null }) {
  const [closed, setClosed] = useState(() => new Set());
  const [kept, setKept] = useState(loadDismissed);
  useEffect(() => {
    setClosed((c) => ([...c].some((k) => k.startsWith("sampled:") && k !== `sampled:${runKey}`)
      ? new Set([...c].filter((k) => !k.startsWith("sampled:") || k === `sampled:${runKey}`)) : c));
  }, [runKey]);
  const shown = notes.filter((n) => n.fixed || !closed.has(closeKey(n, runKey)) && !(n.level === "info" && kept.has(keyOf(n, runKey))));
  if (!shown.length) return null;
  const info = shown.filter((n) => n.level === "info");
  const loud = shown.filter((n) => n.level !== "info");
  const dismissInfo = () => {
    // an unfinished-jobs note depends on the jobs, so it is only hidden for this page load
    setClosed((c) => new Set([...c, ...info.map((n) => closeKey(n, runKey))]));
    const next = new Set([...kept, ...info.filter((n) => n.id !== "resume").map((n) => keyOf(n, runKey))]);
    try { localStorage.setItem(STORE, JSON.stringify([...next].slice(-50))); } catch { /* storage blocked */ }
    setKept(next);
  };
  return (
    <div class="wp-banners">
      {loud.map((n) => (
        <div key={n.id} class={`wp-banner ${n.level}${n.fixed ? " fixed" : ""}`} role={n.fixed ? "status" : "alert"} data-banner={n.id}>
          <span>{n.text}</span>
          {n.action && onAction && <button class="wp-btn sm" type="button" data-testid={`banner-${n.id}-action`} onClick={() => onAction(n.action.tab)}>{n.action.label}</button>}
          {!n.fixed && <button class="wp-iconbtn x" type="button" aria-label="Dismiss" onClick={() => { setClosed((s) => new Set([...s, closeKey(n, runKey)])); onDismiss?.(n.id); }}>{"\u2715"}</button>}
        </div>))}
      {info.length > 0 && <div class="wp-banner info compact" role="status">
        <span class="msgs">{info.map((n) => <span key={n.id} data-banner={n.id}>{n.text}</span>)}</span>
        {info.some((n) => n.id === "resume") && onAction && <button class="wp-btn sm" type="button" onClick={() => onAction("data")}>Open Data</button>}
        <button class="wp-iconbtn x" type="button" aria-label={info.length > 1 ? "Dismiss these notes" : "Dismiss"} title="Dismiss (remembered in this browser)" onClick={dismissInfo}>{"\u2715"}</button>
      </div>}
    </div>
  );
}
