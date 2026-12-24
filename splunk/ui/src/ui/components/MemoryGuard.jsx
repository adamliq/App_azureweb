// The memory guard's choices (splunk/PERFORMANCE.md "Memory guard"): shown when a window is
// over the live limit or the memory estimate (before anything is fetched), and when the watchdog
// stopped a run. Shorten the window (one click sets it), analyse one IP instead, run the window
// in the CLI (text only: the data stays under the organisation's control), or run anyway after a
// typed confirmation (the watchdog still applies). Splitting and sampling come later.
import { useEffect, useRef, useState } from "preact/hooks";
import { fmtNum } from "../format.js";
import { windowThatFits } from "../../ingest/plan.js";

const GB = 2 ** 30;
const gb = (b) => (Number.isFinite(Number(b)) ? `${(Number(b) / GB).toFixed(1)} GB` : "?");
const iso = (t) => new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ");
const hours = (w) => Math.max(1, Math.round((w[1] - w[0]) / 3600));
export const CONFIRM = "run anyway";

/**
 * The windows the Shorten option offers: {newest, first} (either may be null).
 *   g: {plan (with census, rowsPerEvent, estRows, liveEstRows), window: [a, b], fits (live rows), rows (measured)}
 * From the census when the plan has one; else (a run the watchdog stopped) by the share of the
 * measured rows that fits, on whole hours.
 */
export function shortenOptions(g) {
  const w = g?.window;
  const fits = Number(g?.fits);
  if (!Array.isArray(w) || !(w[1] > w[0]) || !(fits > 0)) return { newest: null, first: null };
  const p = g.plan;
  if (p && Array.isArray(p.census) && p.census.length) {
    // a targeted plan's extras grow with the window as its web rows do
    const scale = Number(p.estRows) > 0 && Number(p.liveEstRows) > Number(p.estRows) ? Number(p.liveEstRows) / Number(p.estRows) : 1;
    const max = fits / scale;
    const o = { rowsPerEvent: p.rowsPerEvent || 1 };
    const keep = (x) => (x && !(x[0] === w[0] && x[1] === w[1]) ? x : null);
    return { newest: keep(windowThatFits(p.census, w[0], w[1], max, { ...o, from: "end" })), first: keep(windowThatFits(p.census, w[0], w[1], max, { ...o, from: "start" })) };
  }
  const rows = Number(g.rows);
  if (!(rows > fits)) return { newest: null, first: null };
  const secs = Math.floor(((w[1] - w[0]) * fits) / rows / 3600) * 3600;
  if (secs < 3600) return { newest: null, first: null };
  return { newest: [w[1] - secs, w[1]], first: [w[0], w[0] + secs] };
}

/** The CLI text of a window (copyable; nothing is sent anywhere). */
export function cliText(w, { target = null, cold = false } = {}) {
  const [a, b] = Array.isArray(w) ? w : ["EARLIEST", "LATEST"];
  const t = target && target.length ? target.map((x) => ` --target-ip ${x}`).join("") : "";
  return [
    "# on a machine permitted to export this data from Splunk (it stays under your organisation's control)",
    `python -m webprint.ir fetch --url https://SPLUNKD_HOST:8089 --earliest ${a} --latest ${b} --out live${t}`,
    cold ? `python -m webprint.ir run --no-baseline --config config.json --live live/*.wpir.csv* --live-window ${a},${b}${t} --report report.json`
      : `python -m webprint.ir run --config config.json --baseline baseline/*.wpir.csv* --live live/*.wpir.csv* --live-window ${a},${b}${t} --report report.json`,
  ].join("\n");
}

/**
 * g: {kind: "full" | "targeted" | "cold", stopped (the watchdog stopped a run), mem (memEstimate or
 * the error's detail: est/estBytes, budget, verdict, overLimit, limitRows, liveRows/rows, fits),
 * plan, window, target (CIDRs, only for the CLI text)}
 */
export function MemoryGuard({ g, onShorten, onTarget, onOverride, onClose }) {
  const [typed, setTyped] = useState("");
  const [copied, setCopied] = useState(false);
  const head = useRef(null);
  useEffect(() => { head.current?.focus(); }, [g]);
  if (!g) return null;
  const m = g.mem || {};
  const est = m.est ?? m.estBytes, budget = m.budget;
  const rows = m.liveRows ?? m.rows;
  const over = m.overLimit || m.code === "over_limit";
  const sh = shortenOptions({ ...g, fits: m.fits, rows });
  const why = g.stopped
    ? `The run was stopped${m.stage ? ` during ${m.stage}` : ""} before the tab ran out of memory: it was heading for about ${gb(est)}, more than the ${gb(budget)} this tab can use. Nothing was saved.`
    : over ? `This window holds about ${fmtNum(rows)} rows, more than the ${fmtNum(m.limitRows)} one Analyse in a browser tab supports (about ${gb(est)} of memory, ${gb(budget)} available). Nothing was fetched.`
      : `This window needs about ${gb(est)} of memory, more than the ${gb(budget)} this tab can use (${fmtNum(rows)} rows). Nothing was fetched.`;
  const copy = async () => {
    try { await navigator.clipboard.writeText(cliText(g.window, { target: g.target, cold: g.kind === "cold" })); setCopied(true); } catch { setCopied(false); }
  };
  return (
    <div class="wp-memguard" role="alertdialog" aria-labelledby="wp-memguard-h" aria-describedby="wp-memguard-why" data-testid="mem-guard">
      <h3 id="wp-memguard-h" tabIndex={-1} ref={head}>{g.stopped ? "Stopped before running out of memory" : "Too large for one Analyse in this tab"}</h3>
      <p id="wp-memguard-why" class="wp-small" data-testid="mem-guard-why">{why}</p>
      <ol class="wp-memguard-opts">
        <li data-testid="mem-opt-shorten"><b>Shorten the window.</b>{" "}
          {sh.newest || sh.first ? <>
            {sh.newest && <button class="wp-btn sm" type="button" data-testid="mem-shorten-newest" onClick={() => onShorten(sh.newest)}>Newest {hours(sh.newest)} h (from {iso(sh.newest[0])})</button>}{" "}
            {sh.first && <button class="wp-btn sm" type="button" data-testid="mem-shorten-first" onClick={() => onShorten(sh.first)}>First {hours(sh.first)} h (to {iso(sh.first[1])})</button>}
          </> : <span class="wp-muted">Not even one hour of this window fits: use one of the options below.</span>}</li>
        {g.kind === "full" && <li data-testid="mem-opt-target"><b>Analyse one IP</b> over this window: only its web rows are fetched.{" "}
          <button class="wp-btn sm" type="button" data-testid="mem-target" onClick={() => onTarget(g.window)}>Analyse one IP</button></li>}
        <li data-testid="mem-opt-cli"><b>Run it in the CLI</b> on a machine with more memory (the same report, byte for byte):
          <pre class="wp-pre" data-testid="mem-cli">{cliText(g.window, { target: g.target, cold: g.kind === "cold" })}</pre>
          <button class="wp-btn sm" type="button" onClick={copy}>{copied ? "Copied" : "Copy"}</button></li>
        <li data-testid="mem-opt-override"><b>Run anyway.</b> Earlier runs are released first and the watchdog still stops the run before the tab would crash.{" "}
          <label class="wp-field">Type "{CONFIRM}" to confirm<input value={typed} data-testid="mem-confirm" autocomplete="off" spellcheck={false} onInput={(e) => setTyped(e.currentTarget.value)} /></label>{" "}
          <button class="wp-btn sm" type="button" data-testid="mem-override" disabled={typed.trim().toLowerCase() !== CONFIRM} onClick={onOverride}>Run anyway</button></li>
      </ol>
      <div class="wp-row"><button class="wp-btn" type="button" data-testid="mem-close" onClick={onClose}>Close</button></div>
    </div>
  );
}
