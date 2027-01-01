// The memory guard's choices (splunk/PERFORMANCE.md "Memory guard"): shown when a window is
// over the live limit or the memory estimate (before anything is fetched), and when the watchdog
// stopped a run. Shorten the window (one click sets it), analyse one IP instead, run the window
// in the CLI (text only: the data stays under the organisation's control), or run anyway after a
// typed confirmation (the watchdog still applies), split the window into consecutive runs
// (learn off; each run is kept in browser storage or downloaded), or sample whole time blocks
// within a row budget (opt-in, disclosed in the report as report.sampling).
import { sampledLine, sampledArg } from "../../engine/sampling.js";
import { useEffect, useRef, useState } from "preact/hooks";
import { fmtNum, fmtGB as gb, gbPair } from "../format.js";
import { windowThatFits, splitWindows, planBlocks } from "../../ingest/plan.js";

export { gbPair };
const iso = (t) => new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ");
/** A span [a, b) as "MM-DD HH:MM–HH:MM", with the end's date whenever it falls on another UTC
 *  day (a part ending at the next midnight, a merged sample block of 24 h or more) */
export const spanText = (a, b, sep = "–") => {
  const x = iso(a), y = iso(b);
  return `${x.slice(5)}${sep}${y.slice(0, 10) === x.slice(0, 10) ? y.slice(11) : y.slice(5)}`;
};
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

/**
 * The consecutive windows the Split option offers (a full window with a census only): each
 * fits with a 10 % margin; null when an hour alone is too large or more than 24 runs are needed.
 */
export function splitOptions(g) {
  const w = g?.window, p = g?.plan;
  const fits = Number(g?.fits);
  if (g?.kind !== "full" || !Array.isArray(w) || !(w[1] > w[0]) || !(fits > 0) || !p || !Array.isArray(p.census) || !p.census.length) return null;
  const parts = splitWindows(p.census, w[0], w[1], fits * 0.9, { rowsPerEvent: p.rowsPerEvent || 1 });
  return parts && parts.length > 1 ? parts : null;
}

/**
 * The Sample option (a full window with a census only): whole time blocks within 90 % of the rows
 * that fit, as the engine plans them (planBlocks). → {blocks, estRows, budgetRows} or null when
 * nothing would be sampled or no block fits.
 */
export function sampleOptions(g) {
  const w = g?.window, p = g?.plan;
  const fits = Number(g?.fits);
  if (g?.kind !== "full" || !Array.isArray(w) || !(w[1] > w[0]) || !(fits > 0) || !p || !Array.isArray(p.census) || !p.census.length) return null;
  const budgetRows = Math.max(1, Math.floor(fits * 0.9));
  const sel = planBlocks(p.census, w[0], w[1], { budgetRows, rowsPerEvent: p.rowsPerEvent || 1 });
  if (!sel.sampled || sel.overBudget || !sel.blocks.length) return null;
  return { blocks: sel.blocks, estRows: sel.estRows, budgetRows };
}

/** The CLI text of a window (copyable; nothing is sent anywhere). `sample`: {blocks, budgetRows}. */
export function cliText(w, { target = null, cold = false, sample = null, baseSampling = null } = {}) {
  const [a, b] = Array.isArray(w) ? w : ["EARLIEST", "LATEST"];
  // 0.1.8 (design 8.2): a sampled baseline is rebuilt from the same blocks and recorded as such
  const bs = baseSampling && !cold && Array.isArray(baseSampling.blocks) && baseSampling.blocks.length
    ? ` --baseline-window "${baseSampling.blocks.map(([x, y]) => `${x},${y}`).join(";")}" --baseline-sampled "${sampledArg(baseSampling)}"` : "";
  const t = target && target.length ? target.map((x) => ` --target-ip ${x}`).join("") : "";
  const head = "# on a machine permitted to export this data from Splunk (it stays under your organisation's control)";
  if (sample && sample.blocks?.length) {
    // the blocks are fetched one by one; the run keeps the rows whose time is in a block
    return [head, ...sample.blocks.map(([x, y], i) => `python -m webprint.ir fetch --url https://SPLUNKD_HOST:8089 --earliest ${x} --latest ${y} --out live/block${i + 1}`),
      `python -m webprint.ir run --config config.json --baseline baseline/*.wpir.csv*${bs} --live live/*/*.wpir.csv* --live-window "${sample.blocks.map(([x, y]) => `${x},${y}`).join(";")}" --live-budget-rows ${sample.budgetRows} --report report.json`].join("\n");
  }
  return [
    head,
    `python -m webprint.ir fetch --url https://SPLUNKD_HOST:8089 --earliest ${a} --latest ${b} --out live${t}`,
    cold ? `python -m webprint.ir run --no-baseline --config config.json --live live/*.wpir.csv* --live-window ${a},${b}${t} --report report.json`
      : `python -m webprint.ir run --config config.json --baseline baseline/*.wpir.csv*${bs} --live live/*.wpir.csv* --live-window ${a},${b}${t} --report report.json`,
  ].join("\n");
}

/** The banner text of a sampled run (report.sampling) */
export function samplingText(sm) {
  const l = sm?.live;
  // 0.1.8: a sampled baseline (report.sampling.baseline) is named on every run scored against it
  const base = sm?.baseline ? sampledLine(sm.baseline) : null;
  if (!l || !Array.isArray(l.blocks)) return base;
  const n = l.blocks.length;
  return (base ? base + " " : "") + `Sampled run: ${n} time block${n === 1 ? "" : "s"} of the window within ${fmtNum(l.budget_rows)} rows (${l.blocks.map(([a, b]) => spanText(a, b, " \u2013 ")).join(", ")} UTC). Sessions outside the blocks are not in this report, and sessions crossing a block edge are cut.`;
}

/**
 * g: {kind: "full" | "targeted" | "cold", stopped (the watchdog stopped a run), mem (memEstimate or
 * the error's detail: est/estBytes, budget, verdict, overLimit, limitRows, liveRows/rows, fits),
 * plan, window, target (CIDRs, only for the CLI text)}
 */
export function MemoryGuard({ g, onShorten, onTarget, onOverride, onClose, onSplit = null, onSample = null, onDetailOff = null, returnTo = null, baseSampling = null }) {
  const [typed, setTyped] = useState("");
  const [copied, setCopied] = useState(false);
  const [dl, setDl] = useState(false);
  const head = useRef(null);
  // a non-modal panel in the page: focus moves to its heading when it opens, Escape closes it,
  // and focus goes back to what opened it (Analyse, Estimate) when it closes
  // (returnTo: a selector for when nothing outside the panel had focus, e.g. a button disabled
  // while the window was planned)
  const opener = useRef(null);
  const root = useRef(null);
  useEffect(() => {
    if (!g) return;
    if (!opener.current && typeof document !== "undefined") {
      const a = document.activeElement;
      opener.current = a && a !== document.body && !root.current?.contains(a) ? a : null;
    }
    head.current?.focus();
  }, [g]);
  useEffect(() => () => {
    if (typeof document === "undefined") return;
    const a = document.activeElement;
    if (a && a !== document.body && a.isConnected && !root.current?.contains(a)) return;   // focus moved on elsewhere
    const o = opener.current?.isConnected && !opener.current.disabled ? opener.current : returnTo ? document.querySelector(returnTo) : null;
    o?.focus?.();
  }, []);
  if (!g) return null;
  const m = g.mem || {};
  const est = m.est ?? m.estBytes, budget = m.budget;
  const rows = m.liveRows ?? m.rows;
  const over = m.overLimit || m.code === "over_limit";
  const sh = shortenOptions({ ...g, fits: m.fits, rows });
  const parts = onSplit ? splitOptions({ ...g, fits: m.fits }) : null;
  const smp = onSample ? sampleOptions({ ...g, fits: m.fits }) : null;
  // without browser storage a released run cannot be opened again: each report is downloaded
  const mustDl = !m.spill;
  const [estGB, budgetGB] = gbPair(est, budget);
  const why = g.stopped
    ? `The run was stopped${m.stage ? ` during ${m.stage}` : ""} before the tab ran out of memory: it was heading for about ${estGB}, more than the ${budgetGB} this tab can use. Nothing was saved.`
    : over ? `This window holds about ${fmtNum(rows)} rows, more than the ${fmtNum(m.limitRows)} one Analyse in a browser tab supports (about ${estGB} of memory, ${budgetGB} available). Nothing was fetched.`
      : `This window needs about ${estGB} of memory, more than the ${budgetGB} this tab can use (${fmtNum(rows)} rows). Nothing was fetched.`;
  const copy = async () => {
    try { await navigator.clipboard.writeText(cliText(g.window, { target: g.target, cold: g.kind === "cold", baseSampling })); setCopied(true); } catch { setCopied(false); }
  };
  return (
    <div class="wp-memguard" ref={root} role="region" aria-labelledby="wp-memguard-h" aria-describedby="wp-memguard-why" data-testid="mem-guard"
      onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); onClose(); } }}>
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
        {onDetailOff && !g.stopped && !over && g.kind === "full" && m.verdict === "block" && m.detailOff && m.detailOff.verdict !== "block" && <li data-testid="mem-opt-detail">
          <b>Analyse without per-session detail</b> (about {gb(m.detailOff.est)}): the report keeps every anomaly, campaign and pattern, but no per-session results, and each session gets 3 neighbours instead of 5, so the scores differ slightly from a run with detail. The CLI gives the same report with <span class="wp-mono">--no-detail</span>.{" "}
          <button class="wp-btn sm" type="button" data-testid="mem-detail-off" onClick={onDetailOff}>Analyse without detail</button></li>}
        {parts && <li data-testid="mem-opt-split"><b>Split into {parts.length} consecutive runs</b> ({parts.map((x) => spanText(x[0], x[1])).join(", ")}),
          one after another with learn off, so the baseline is the same for every run. {mustDl ? "This browser cannot keep earlier runs in its storage, so each report is downloaded as it finishes." : "Earlier runs are kept in this browser's storage and open from the Runs list."}{" "}
          Sessions that cross a boundary are cut in two. Each run is the CLI's <span class="wp-mono">--live-window a,b</span> run of its part.{" "}
          <label class="wp-check"><input type="checkbox" data-testid="mem-split-download" checked={mustDl || dl} disabled={mustDl} onChange={(e) => setDl(e.currentTarget.checked)} /> Download each report (JSON)</label>{" "}
          <button class="wp-btn sm" type="button" data-testid="mem-split" onClick={() => onSplit(parts, { download: mustDl || dl })}>Run {parts.length} parts</button></li>}
        {smp && <li data-testid="mem-opt-sample"><b>Sample whole time blocks</b> within {fmtNum(smp.budgetRows)} rows: {smp.blocks.length} block{smp.blocks.length === 1 ? "" : "s"} of the window (about {fmtNum(smp.estRows)} rows), learn off.
          The report says it was sampled (a banner, and <span class="wp-mono">report.sampling</span>); sessions outside the blocks are not analysed. The CLI gives the same report with <span class="wp-mono">--live-window "a,b;c,d" --live-budget-rows {smp.budgetRows}</span>.{" "}
          <button class="wp-btn sm" type="button" data-testid="mem-sample" onClick={() => onSample(smp)}>Analyse a sample</button></li>}
        <li data-testid="mem-opt-cli"><b>Run it in the CLI</b> on a machine with more memory (the same report, byte for byte):
          <pre class="wp-pre" data-testid="mem-cli">{cliText(g.window, { target: g.target, cold: g.kind === "cold", baseSampling })}</pre>
          <button class="wp-btn sm" type="button" onClick={copy}>{copied ? "Copied" : "Copy"}</button></li>
        <li data-testid="mem-opt-override"><b>Run anyway.</b> Earlier runs are released (moved to this browser's storage when it has room) and the watchdog still stops the run before the tab would crash.{" "}
          <label class="wp-field">Type "{CONFIRM}" to confirm<input value={typed} data-testid="mem-confirm" autocomplete="off" spellcheck={false} onInput={(e) => setTyped(e.currentTarget.value)} /></label>{" "}
          <button class="wp-btn sm" type="button" data-testid="mem-override" disabled={typed.trim().toLowerCase() !== CONFIRM} onClick={onOverride}>Run anyway</button></li>
      </ol>
      <div class="wp-row"><button class="wp-btn" type="button" data-testid="mem-close" onClick={onClose}>Close</button></div>
    </div>
  );
}
