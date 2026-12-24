// The targeted-run banner (splunk/DESIGN.md 22.8): on every view while the open run analysed one
// address or range only, what was targeted and what a targeted run does not evaluate. Not
// dismissible: it changes how every number on the page reads.
import { targetBanner } from "../model/lookup.js";

export function TargetBanner({ target, onInvestigate }) {
  const b = targetBanner(target);
  if (!b) return null;
  return (
    <div class="wp-banners">
      <div class="wp-banner target" role="status" data-testid="target-banner">
        <div class="line">
          <span class="msgs">
            <b>Targeted run: <span class="wp-mono">{b.who}</span></b>
            {b.window ? <> (window {b.window})</> : null}
            {" \u00b7 "}{b.counts}
            {b.claims > 0 && <>{" \u00b7 "}<span title="Requests from other clients that named the target in a spoofed X-Forwarded-For header: shown as evidence, never attributed">spoofed claims: {b.claims.toLocaleString("en-US")}</span></>}
            {" \u00b7 "}Clusters, campaigns across clients and emerging/vanished are not evaluated in targeted mode.
          </span>
          {onInvestigate && <button class="wp-btn sm" type="button" onClick={onInvestigate}>Investigate</button>}
        </div>
        {b.noBaseline && <div class="line" data-testid="target-banner-nobaseline">
          <span class="msgs"><b>No baseline:</b> nothing was compared with past behaviour. Not available: {b.withoutBaseline.join(", ")}.</span>
        </div>}
        {b.noBaseline && <div class="line">
          <span class="msgs">Only a strong attack match (an attack pattern or a threat indicator) flags a session; a benign or weak pattern match does not{b.sessions ? <>, so 0 flagged is possible. All {b.sessions.toLocaleString("en-US")} {b.sessions === 1 ? "session is" : "sessions are"} listed in Investigate.</> : "."}</span>
        </div>}
        <details class="wp-details">
          <summary>What a targeted run leaves out</summary>
          <div class="wp-small">
            {b.notEvaluated.length > 0 && <div><b>Not evaluated:</b> {b.notEvaluated.join(", ")}.</div>}
            {b.partial.length > 0 && <div><b>Partial</b> (computed from the target's sessions and the baseline only): {b.partial.join(", ")}.</div>}
            {b.noBaseline && <div><b>Without a baseline</b> (nothing compared with past behaviour): {b.withoutBaseline.join(", ")}.</div>}
            <div>{b.noBaseline ? "Patterns, signals, fingerprints and kill chains from the window are complete; outlier scores, neighbours, seen-before and novelty are not evaluated."
              : "Per-session results (outliers, patterns, signals, fingerprints, neighbours, kill chains) are complete."} A targeted run never learns.</div>
          </div>
        </details>
      </div>
    </div>
  );
}
