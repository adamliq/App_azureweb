// The AI-fidelity card of one address (Investigate, DESIGN.md 30, splunk/DESIGN.md 28): where its
// AI assessment stands and why. The state and the highest tier these data could reach, the
// reaction-to-failures signals that fired (with their measured values), did not fire or were
// contradicted, the missing data, what would raise it, and whether the address is High fidelity.
// Each item has a state word next to it, so colour is never the only cue. The texts come from
// engine/aifid.js: counts, seconds and shares only.
import { useContext } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync } from "./basic.jsx";
import { aiStateText, REACT_SUB_LABEL, REACT_SUB_NOTE, REACT_NOTE, PAYLOAD_SLOT, AIFID_TOOLING_LINE, AIFID_TOOLING_JOINED, CORR_LABEL, HIFI_FAMILY_SHORT, BLOCKLIST_LABEL, reactLines, sentence } from "../labels.js";
import { MISSING_TEXT, PV_MISSING_TEXT } from "../../engine/react.js";
const MARK = { fired: "\u2713", not_fired: "\u2013", contra: "\u2715", missing: "?" };

/** One item: the state word (with a mark) and its text */
/** The text without a leading repeat of its label ("varied payload structure: 79 shapes" under
 * the label "Varied payload structure" -> "79 shapes") (pure; tested) */
export function dropLabel(label, text) {
  const t = String(text ?? "");
  if (!label) return t;
  const l = String(label).toLowerCase();
  if (t.toLowerCase().startsWith(l)) {
    const rest = t.slice(l.length).replace(/^[:;,.]?\s*/, "");
    return rest || t;
  }
  return t;
}

export function StateItem({ state, word, label, text, note }) {
  text = dropLabel(label, text);
  return (
    <li data-testid={`aif-${state}`}>
      <span class={`wp-aif-st ${state}`}><span aria-hidden="true">{MARK[state] || ""} </span>{word}</span>
      <span>{label && <b title={note || undefined}>{label}: </b>}{text}</span>
    </li>
  );
}

/** "AI involvement unconfirmed · highest reachable from web logs: medium",
 * "AI assistance suspected (low, behaviour only) · ..." */
export function aifHeader(x) {
  const ai = aiStateText(x.ai, x.confidence, x.ai === "suspected" && x.effect === "behaviour_only");
  return x.ceiling === "high" ? `${ai} \u00b7 recorded by host telemetry` : `${ai} \u00b7 highest reachable from web logs: medium`;
}

/** The High-fidelity line: "Qualifies: telemetry, web" or "Does not qualify: 1 of 2 families (web)" */
export function hifiLine(h) {
  if (!h) return "";
  const fams = h.families.map((f) => HIFI_FAMILY_SHORT[f] || f).join(", ");
  if (h.qualifies) return `Qualifies: ${fams}`;
  return `Does not qualify: ${h.families.length} of ${h.min} families${fams ? ` (${fams})` : ""}`;
}

/** The host-telemetry line: needed (no_host_telemetry missing), joined with no AI tooling, or
 * nothing when tooling was recorded (the header says so) */
export function toolingLine(x) {
  if ((x?.missing || []).some((m) => m.id === "no_host_telemetry")) return AIFID_TOOLING_LINE;
  return x?.ceiling === "high" ? "" : AIFID_TOOLING_JOINED;
}

export function AiFidelityCard({ ip }) {
  const { api, run, alGen = 0, ctxGen = 0 } = useContext(Ctx);
  const can = !!run && api.can("ipAiFidelity");
  const q = useAsync(() => (can && ip ? api.q("ipAiFidelity", { ip }) : null), [run?.runId, ip, can, alGen, ctxGen]);
  const d = q.data;
  if (!can || !d || !d.available || !d.listed) return null;
  const x = d.reasons;
  const h = d.hifi;
  return (
    <Card title="AI fidelity" id="inv-aifid" sub="How far these data support AI involvement for this address, which reaction-to-failures signals fired, and what is missing. The execution assessment never changes a score or verdict.">
      <div class="wp-aif" data-testid="inv-aifid">
        <p class="wp-aif-head" data-testid="aif-head"><b>{aifHeader(x)}</b></p>
        {!d.react && <p class="wp-small wp-muted" style={{ margin: 0 }} data-testid="aif-no-react">Reaction evidence not in this report (older engine).</p>}
        <div class="wp-aif-cols">
          <div><h3>Fired</h3>
            {x.fired.length ? <ul class="wp-aif-list" aria-label="Fired">{x.fired.map((f) => <StateItem key={f.id} state="fired" word="fired" label={REACT_SUB_LABEL[f.id]} note={REACT_SUB_NOTE[f.id]} text={f.text} />)}</ul>
              : <p class="wp-small wp-muted" style={{ margin: 0 }}>No reaction signal fired.</p>}</div>
          <div><h3>Not fired or contradicted</h3>
            {x.not_fired.length + x.contra.length ? <ul class="wp-aif-list" aria-label="Not fired or contradicted">
              {x.not_fired.map((f) => <StateItem key={`n${f.id}`} state="not_fired" word="not fired" label={REACT_SUB_LABEL[f.id]} note={REACT_SUB_NOTE[f.id]} text={f.text} />)}
              {x.contra.map((f) => <StateItem key={`c${f.id}`} state="contra" word="contradicted" label={REACT_SUB_LABEL[f.id] || "Reaction pattern"} text={f.text} />)}</ul>
              : <p class="wp-small wp-muted" style={{ margin: 0 }}>None.</p>}</div>
          <div><h3>Missing data</h3>
            {x.missing.length ? <ul class="wp-aif-list" aria-label="Missing data">{x.missing.map((m) => <StateItem key={m.id} state="missing" word="missing" text={sentence(m.text)} />)}</ul>
              : <p class="wp-small wp-muted" style={{ margin: 0 }}>Nothing missing.</p>}</div>
        </div>
        {x.fired.some((f) => f.id === "payload") && <div class="wp-small" data-testid="aif-slot">{PAYLOAD_SLOT[0].toUpperCase() + PAYLOAD_SLOT.slice(1)}.</div>}
        <div class="wp-small" data-testid="aif-corr">Corroborators (not claims): {x.corroborators.present.length ? x.corroborators.present.map((c) => CORR_LABEL[c] || c).join(", ") : "none"}
          {" \u00b7 "}adaptive automation: {x.precondition.adaptive || "not assessed"}{x.precondition.met ? "" : " (an AI tier needs medium or above)"}</div>
        <div class="wp-small" data-testid="aif-next">Next: {sentence(x.next)}.</div>
        {toolingLine(x) && <div class="wp-small wp-muted" data-testid="aif-tooling">{toolingLine(x)}</div>}
        <div class="wp-small" data-testid="aif-hifi"><b>High fidelity:</b> {hifiLine(h)}{h.blocklist && h.qualifies ? ` \u00b7 IP list: ${BLOCKLIST_LABEL[h.blocklist] || h.blocklist}` : ""}
          {h.families.length + (h.notes || []).length > 0 && <ul style={{ margin: "2px 0 0 18px", padding: 0 }}>
            {h.families.map((f) => <li key={f}>{h.reasons[f]}</li>)}
            {(h.notes || []).map((n) => <li key={n} class="wp-muted">{n}</li>)}</ul>}</div>
        <div class="wp-small wp-muted" data-testid="aif-note">{sentence(x.note || REACT_NOTE)}.</div>
      </div>
    </Card>
  );
}

/** The session panel's "Reaction to failures" block (Classification section): three evidence lines */
export function ReactionBlock({ rx, corroborators = [] }) {
  if (!rx || typeof rx !== "object") return null;
  const lines = reactLines(rx, (c, b, sub) => {
    if (sub === "payload" && PV_MISSING_TEXT[c]) return PV_MISSING_TEXT[c].replaceAll("{n}", String(b.payload?.n || 0)).replaceAll("{k}", "8");
    const t = b.think || {}, p = b.rephrase || {};
    const ctx = { few_failures: [t.n || 0, 6], few_successes: [t.ok_n || 0, 5], no_latency: [t.no_latency || 0, 0], few_blocks: [p.after_block || 0, 4] };
    const [n, k] = ctx[c] || [0, 0];
    return (MISSING_TEXT[c] || c).replaceAll("{n}", String(n)).replaceAll("{k}", String(k));
  });
  const fam = rx.family || "not_assessed";
  return (
    <div class="wp-react" data-testid="session-react">
      <h3 title={REACT_NOTE}>Reaction to failures</h3>
      {fam === "not_assessed" ? <div class="wp-small wp-muted">Not assessed{rx.reason ? `: ${MISSING_TEXT[rx.reason] || rx.reason}` : ""}.</div>
        : <ul class="wp-aif-list">{lines.map((l) => <StateItem key={l.id} state={l.state === "band" ? "not_fired" : l.state} word={l.word} label={l.label} note={REACT_SUB_NOTE[l.id]} text={l.text} />)}</ul>}
      {rx.payload?.slot && <div class="wp-small" data-testid="session-react-slot">{PAYLOAD_SLOT}.</div>}
      {rx.effect === "raised" && <div class="wp-small" data-testid="session-react-raised">Raised to medium by the reaction pattern and {corroborators.length ? corroborators.map((c) => CORR_LABEL[c] || c).join(", ") : "an external corroborator"}.</div>}
      {rx.effect === "behaviour_only" && <div class="wp-small" data-testid="session-react-alone">AI assistance suspected at low from this pattern alone (behaviour only): no external corroborator. Medium needs one.</div>}
      {rx.effect === "capped" && <div class="wp-small wp-muted">The reaction pattern would raise the AI confidence, but telemetry completeness caps it.</div>}
      <div class="wp-small wp-muted">Family: {fam.replace("_", " ")}; {REACT_NOTE}.</div>
    </div>
  );
}
