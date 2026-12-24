// The kill chain of one campaign (DESIGN.md 13.4): the eight stages as a stepper with time
// offsets and basis (attempt / status-inferred / corroborated: outline, hatched, solid), each
// event's evidence and join, FULL CHAIN (observed or web-inferred) or partial, what is missing
// and why.
import { TABLES, stageLabel, sourceLabel, SOURCE_NOTE, BASIS_LABEL, BASIS_NOTE, fullChainLabel, FULL_CHAIN_NOTE } from "../labels.js";
import { fmtOffset, fmtTime } from "../format.js";
import { STAGE_COLORS } from "../charts.jsx";

const JOIN_LABEL = { ip: "same IP", device: "same device", identity: "same identity", "/24": "same /24 network", "/64": "same /64 network" };

export function KillChain({ campaign }) {
  const kc = campaign?.kill_chain;
  if (!kc) {
    return <div class="wp-muted wp-small">No kill chain: none of the extra sources (Defender, Key Vault, Entra, Graph) joined this campaign
      {campaign?.agentic ? ", although its web sessions show adaptive automation" : ""}.</div>;
  }
  const stages = kc.stages || {};
  const tts = kc.time_to_stage || {};
  const basis = kc.stage_basis || {};
  const events = [...(kc.events || [])].sort((a, b) => a.ts - b.ts || TABLES.kill_chain.indexOf(a.stage) - TABLES.kill_chain.indexOf(b.stage));
  return (
    <div>
      <div class="wp-row">
        <b data-testid="kc-full" title={kc.full_chain ? FULL_CHAIN_NOTE[kc.full_chain_observed ? "observed" : kc.full_chain_inferred ? "inferred" : ""] || undefined : undefined}>
          {kc.full_chain ? fullChainLabel(kc) : "Partial chain"}</b>
        <span class="wp-muted wp-small">{Object.keys(stages).length} of {TABLES.kill_chain.length} stages in {fmtOffset(kc.elapsed_s)}
          {kc.machine_speed ? " \u00b7 machine speed" : ""}{kc.order_ok === false ? " \u00b7 stages out of order" : ""}{kc.within_window === false ? " \u00b7 outside the window" : ""}</span>
      </div>
      <div class="wp-stepper-box"><div class="wp-stepper" role="list" aria-label="Kill-chain stages">
        {TABLES.kill_chain.map((s) => {
          const b = s in stages ? basis[s] : undefined;
          return (
            <div key={s} role="listitem" data-basis={b || undefined} title={b ? `${stageLabel(s)}: ${BASIS_NOTE[b] || b}` : undefined}
              class={`wp-step ${s in stages ? "seen" : ""} ${b ? `basis-${b}` : ""}`}
              style={s in stages ? { borderTop: `3px ${b === "attempt" ? "dashed" : "solid"} ${STAGE_COLORS[s]}`, "--stage": STAGE_COLORS[s] } : undefined}>
              <div class="n">{stageLabel(s)}</div>
              <div class="t">{s in stages ? fmtOffset(tts[s] ?? 0) : "not seen"}</div>
              {b && <div class="t wp-basis">{BASIS_LABEL[b] || b}</div>}
            </div>);
        })}
      </div></div>
      {events.map((e, i) => (
        <div class="wp-evidence" key={i}>
          <span class="wp-tag" style={{ borderLeft: `3px solid ${STAGE_COLORS[e.stage] || "var(--axis)"}` }}>{stageLabel(e.stage)}</span>
          <span class="wp-small wp-muted">{sourceLabel(e.source)}<br />{fmtTime(e.ts)}</span>
          <span>{e.what}<br /><span class="wp-small wp-muted">joined by {(e.joins || [e.join]).map((j) => JOIN_LABEL[j] || j).join(", ")}{e.confidence ? ` \u00b7 ${e.confidence}` : ""}</span></span>
        </div>))}
      {kc.full_chain_inferred && <p class="wp-small" data-testid="kc-inferred-note" style={{ marginTop: "8px" }}>{FULL_CHAIN_NOTE.inferred}</p>}
      {kc.confirmed_by && <p class="wp-small" data-testid="kc-confirmed" style={{ marginTop: "8px" }}><b>Outcome confirmed by host telemetry:</b> {sourceLabel(kc.confirmed_by.source)} ({stageLabel(kc.confirmed_by.stage)}), joined by {JOIN_LABEL[kc.confirmed_by.join] || kc.confirmed_by.join}.</p>}
      {kc.missing_stages?.length > 0 && <p class="wp-small" style={{ marginTop: "8px" }}><b>Not seen:</b> {kc.missing_stages.map(stageLabel).join(", ")}.</p>}
      {kc.missing_sources?.length > 0 && <p class="wp-small"><b>Sources that would show them:</b> {kc.missing_sources.map((s) => `${sourceLabel(s)} (${SOURCE_NOTE[s] || ""})`).join("; ")}.</p>}
      {kc.mitre?.length > 0 && <details class="wp-details"><summary>ATT&CK techniques ({kc.mitre.length})</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{kc.mitre.map((m) => <li key={m}>{m}</li>)}</ul></details>}
    </div>
  );
}
