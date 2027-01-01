// Everything about one session (DESIGN.md 13.2): triage, signals, patterns with their evidence,
// timing, motifs, stages, campaign and cluster, fingerprint, edges, neighbours, related sessions.
import { Card, Empty, Verdict, Risk, TypeBadges, CopyButton, FamilyTag, InvestigateButton } from "./basic.jsx";
import { VirtualTable } from "./VirtualTable.jsx";
import { PatternEvidence } from "./Explain.jsx";
import { fmtNum, fmtScore, fmtTime, fmtBytes, fmtDur, plural } from "../format.js";
import { sigLabel, stageLabel, fullChainLabel, OUTCOME_LABEL, AXIS_NOTE, EXEC_NOTE, EXEC_METRICS, TC_CAP_NOTE,
  EXEC_LABEL, AI_LABEL, BEHAVIOUR_ONLY, aiStateText, UNKNOWN_REASON_LABEL, TIER_LABEL, CLAIMS_NOTE, CLASSIFY_NOTE, claimsText, tcInputLabel } from "../labels.js";
import { rawEventsSpl } from "../env.js";
import { CisaBadge, CisaSection } from "./CisaBadge.jsx";
import { ReactionBlock } from "./AiFidelity.jsx";
import { TrafficBlock } from "./Marks.jsx";
import { sessionTraffic } from "../model/traffic.js";

function Neighbours({ title, hits, onOpen }) {
  if (!hits?.length) return <div class="wp-small wp-muted">{title}: none</div>;
  return (
    <div>
      <div class="wp-small" style={{ fontWeight: 600, marginTop: "6px" }}>{title}</div>
      {hits.map((h) => (
        <div class="wp-nb" key={h.session_id}>
          <span class="wp-scorebar" style={{ width: `${Math.max(2, (h.score || 0) * 60)}px` }} />
          <span class="score">{fmtScore(h.score)}</span>{" "}
          <button class="wp-link wp-mono" type="button" onClick={() => onOpen?.(h.session_id)}>{h.session_id}</button>
          <span class="wp-small wp-muted"> {fmtTime(h.start)}</span>
        </div>
      ))}
    </div>
  );
}

const EDGE_COLUMNS = [
  { key: "host", label: "Host", width: 190, grow: true, render: (r) => <span class="wp-mono" title={r.host}>{r.host}</span> },
  { key: "route", label: "Route", width: 220, render: (r) => <span class="wp-mono" title={`${r.method} ${r.route}`}>{r.method} {r.route}</span> },
  { key: "category", label: "Src", width: 50 },
  { key: "requests", label: "Req", width: 60, num: true, render: (r) => fmtNum(r.requests) },
  { key: "s2xx", label: "2xx", width: 54, num: true },
  { key: "s4xx", label: "4xx", width: 54, num: true },
  { key: "s5xx", label: "5xx", width: 54, num: true },
  { key: "waf_blocked", label: "WAF blk", width: 72, num: true },
  { key: "bytes_out", label: "Out", width: 70, num: true, render: (r) => fmtBytes(r.bytes_out) },
  { key: "sensitive", label: "Sensitive", width: 90, render: (r) => r.sensitive || "" },
];

/** Execution metrics and telemetry completeness of an anomaly (classification C, stage 3) */
function Execution({ c }) {
  const m = c?.metrics || {};
  const comp = c?.completeness;
  const fmt = (v) => (v === null || v === undefined ? "unknown" : typeof v === "boolean" ? (v ? "yes" : "no")
    : typeof v === "number" ? fmtNum(v, Number.isInteger(v) ? 0 : 2) : String(v));
  return (
    <>
      <h3 title={EXEC_NOTE}>Execution (how it ran)</h3>
      <div class="wp-ev" data-testid="session-exec">
        {EXEC_METRICS.filter(([k]) => k in m).map(([k, label]) => (
          <span class={`wp-tag${m[k] === null ? " wp-muted" : ""}`} key={k}>{label} {fmt(m[k])}</span>))}
      </div>
      {comp && <div class="wp-small wp-muted" data-testid="session-tc">
        Telemetry completeness {fmtNum(comp.tc, 2)} ({comp.res === "ms" ? "millisecond" : "1-second"} timestamps)
        {comp.cap ? ` \u00b7 ${TC_CAP_NOTE[comp.cap] || comp.cap}` : ""}
        {comp.missing?.length ? ` \u00b7 missing: ${comp.missing.map(tcInputLabel).join(", ")}` : ""}</div>}
    </>
  );
}

/** The two-axis classification of an anomaly (DESIGN.md 13.14 I): the statement, attack and
 * execution boxes, and the client claims. Reports from before the classifier have no statement. */
function Classification({ c }) {
  if (!c?.execution) return null;
  const at = c.attack || {}, ex = c.execution;
  const aiText = aiStateText(ex.ai, ex.ai === "suspected" ? (ex.labels || []).find((l) => l.label === "ai_suspected")?.confidence : null, ex.react?.effect === "behaviour_only");
  // an AI-suspected primary carries its confidence in the bold line, so the AI state is not repeated below it
  const aiPrimary = ex.primary === "ai_suspected" && ex.ai === "suspected";
  return (
    <>
      <h3 title={CLASSIFY_NOTE}>Classification</h3>
      <p style={{ margin: "4px 0 6px" }} data-testid="session-statement"><b>{c.statement}</b></p>
      {c.llm_note && <div class="wp-small wp-warntext" data-testid="session-llm-note">{c.llm_note}</div>}
      <div class="wp-cls-boxes">
        <div class="wp-cls-box" data-testid="session-attack">
          <div class="wp-small wp-muted">Attack confidence</div>
          <div><b>{TIER_LABEL[at.tier] || at.tier}</b> <span class="wp-small wp-muted">({at.basis === "analyst" ? "triage verdict" : "attack signals, not triaged"})</span></div>
          {at.outcome && <div class="wp-small">Outcome: {OUTCOME_LABEL[at.outcome] || at.outcome}</div>}
        </div>
        <div class="wp-cls-box" data-testid="session-execution">
          <div class="wp-small wp-muted">Execution</div>
          <div><b>{aiPrimary ? aiText : (EXEC_LABEL[ex.primary] || ex.primary)}</b>{ex.unknown_reason ? <span class="wp-small wp-muted"> ({UNKNOWN_REASON_LABEL[ex.unknown_reason] || ex.unknown_reason})</span> : ""}</div>
          {!aiPrimary && <div class="wp-small">{aiText}</div>}
        </div>
      </div>
      {ex.labels?.map((l) => (
        <details class="wp-details" key={l.label} data-testid="session-label">
          <summary>{EXEC_LABEL[l.label] || l.label} {"\u00b7"} {l.confidence}{l.label === "ai_suspected" && ex.react?.effect === "behaviour_only" ? `, ${BEHAVIOUR_ONLY}` : ""}{l.groups?.length ? ` (${l.groups.join(", ")})` : ""}</summary>
          {l.because?.length > 0 && <ul style={{ margin: "0 0 0 18px", padding: 0 }}>{l.because.map((x, i) => <li key={i}>{x}</li>)}</ul>}
          {l.against?.length > 0 && <div class="wp-small"><span class="wp-muted">Against:</span> {l.against.join("; ")}</div>}
          {l.missing?.length > 0 && <div class="wp-small wp-muted">Not measured: {l.missing.map((m) => `${m.field} (${m.reason})`).join(", ")}</div>}
          <div class="wp-small wp-muted">{l.caveat}</div>
        </details>))}
      {ex.react && <ReactionBlock rx={ex.react} corroborators={(ex.labels || []).find((l) => l.label === "ai_suspected")?.evidence?.filter((e) => e?.k === "corroborator").map((e) => e.v) || []} />}
      {ex.claims?.length > 0 && <div class="wp-claims wp-small" data-testid="session-claims" title={CLAIMS_NOTE}>
        <span class="wp-muted">Client claims (not attribution evidence):</span> {claimsText(ex.claims)}</div>}
    </>
  );
}

export function SessionPanel({ detail, onOpen, env, toast, api, onCampaign, onGraph, onInvestigate }) {
  if (!detail) return <Empty title="Select a session">Pick a row to see its triage, signals, matched patterns and nearest baseline sessions.</Empty>;
  const d = detail;
  const a = d.analysis;
  const sid = d.session_id;
  const spl = rawEventsSpl(d);
  const nb = d.neighbours;
  const edges = (d.edges || []).filter((e) => !e.note);
  const canPrompt = !!api?.can?.("prompt");
  return (
    <div>
      <div class="wp-card-head">
        <h2 class="wp-mono" style={{ fontSize: "13.5px", wordBreak: "break-all" }}>{sid}</h2>
        <div class="wp-row">
          {env?.inSplunk
            ? <a class="wp-btn sm" href={env.searchUrl(spl, Math.floor(d.start) - 60, Math.ceil(d.end || d.start) + 60)} target="_blank" rel="noopener">Open raw events in Search</a>
            : <button class="wp-btn sm" type="button" disabled title="Available inside Splunk">Open raw events in Search</button>}
          {d.anomaly && <CopyButton label="Copy LLM prompt" toast={toast} disabled={!canPrompt}
            title={canPrompt ? "The system and user prompt the Python Claude analyst would send, to paste into an LLM you are allowed to use (nothing leaves this browser)" : "This run cannot build the prompt"}
            text={async () => (await api.q("prompt", { sessionId: sid })).prompt} />}
          {onGraph && <button class="wp-btn sm" type="button" onClick={() => onGraph(d.entity)}>Show in graph</button>}
        </div>
      </div>
      <p class="wp-small" style={{ margin: "2px 0 8px" }}>{d.display}</p>
      <dl class="wp-kv" style={{ margin: "8px 0" }}>
        <dt>Entity</dt><dd><span class="wp-mono">{d.entity}</span> <span class="wp-muted">({d.kind})</span>{onInvestigate && <>{" "}<InvestigateButton entity={d.entity} onInvestigate={onInvestigate} /></>}</dd>
        <dt>Window</dt><dd>{fmtTime(d.start)} {"\u2192"} {fmtTime(d.end)} ({fmtDur((d.end || d.start) - d.start)})</dd>
        <dt>Result</dt><dd><TypeBadges types={d.types} />{d.cisaInfo && <>{" "}<CisaBadge c={d.cisaInfo} showStrength /></>}</dd>
        {d.ctxLine && <><dt>Splunk</dt><dd class="wp-small" data-testid="ctx-compact">{d.ctxLine}</dd></>}
        <dt>NN similarity</dt><dd>{d.nn_score === null || d.nn_score === undefined ? <span class="wp-muted" data-testid="nn-not-evaluated">not evaluated (no baseline)</span>
          : <>{fmtScore(d.nn_score)} (own history {fmtScore(d.own_history_score)}){d.nn_session ? <> to <button class="wp-link wp-mono" type="button" onClick={() => onOpen?.(d.nn_session)}>{d.nn_session}</button></> : ""}</>}</dd>
        {d.cluster && <><dt>Cluster</dt><dd>{d.cluster.id || d.cluster}{d.clusterInfo ? `: ${d.clusterInfo.size} sessions, similarity ${d.clusterInfo.min_similarity}\u2013${d.clusterInfo.max_similarity}` : ""}</dd></>}
        {d.campaign && <><dt>Campaign</dt><dd><button class="wp-link" type="button" onClick={() => onCampaign?.(d.campaign.id)}>{d.campaign.id}</button>
          {" "}{d.campaign.days ? `${plural(d.campaign.days, "day")}, ` : ""}{d.campaign.entities != null ? plural(d.campaign.entities, "entity", "entities") : "? entities"}, {d.campaign.networks != null ? plural(d.campaign.networks, "network") : "? networks"}
          {d.campaign.agentic ? ` \u00b7 adaptive automation (${AI_LABEL[d.campaignInfo?.classification?.ai] || AI_LABEL.unconfirmed})` : ""}{d.campaign.full_chain ? ` \u00b7 ${fullChainLabel(d.campaign.kill_chain?.full_chain ? d.campaign.kill_chain : d.campaign)}` : ""}{d.campaign.new ? " \u00b7 new" : d.campaign.new === null ? " \u00b7 new or seen before: not compared" : ""}</dd></>}
        {d.outcome && <><dt>Outcome</dt><dd data-testid="session-outcome">{d.outcome.level
          ? <><b>{OUTCOME_LABEL[d.outcome.level] || d.outcome.level}</b>{d.outcome.because?.length ? `: ${d.outcome.because.slice(0, 3).join("; ")}` : ""}
            {d.outcome.missing?.length > 0 && <div class="wp-small wp-muted">{d.outcome.missing.join("; ")}</div>}</>
          : <span class="wp-muted">no attack request seen</span>}</dd></>}
        {d.archetype && <><dt>Archetype</dt><dd>{d.archetype.id} (similarity {fmtScore(d.archetype.sim)}{d.archetype.status ? `, ${d.archetype.status}` : ""})</dd></>}
        {d.suppressed && <><dt>Suppressed</dt><dd>{String(d.suppressed)}</dd></>}
      </dl>
      {a && (
        <>
          <h3>Triage ({a.backend || "heuristic"})</h3>
          <div class="wp-row"><Verdict verdict={a.verdict} /><Risk score={a.risk_score} /></div>
          <p style={{ margin: "6px 0" }}>{a.summary}</p>
          {a.risk_factors?.length > 0 && <ul style={{ margin: "4px 0 6px 18px", padding: 0 }}>{a.risk_factors.map((f, i) => <li key={i}><b>{f.score_modifier >= 0 ? "+" : ""}{f.score_modifier}</b> {f.explanation}{f.axis === "execution" && <span class="wp-tag axis-execution" data-testid="factor-axis" title={AXIS_NOTE}>execution</span>}</li>)}</ul>}
          {a.attack_techniques?.length > 0 && <div class="wp-small"><span class="wp-muted">ATT&CK:</span> {a.attack_techniques.join("; ")}</div>}
          {a.catalogue?.length > 0 && <div class="wp-small"><span class="wp-muted">Catalogue:</span> {a.catalogue.join(", ")}</div>}
          {a.recommended_actions?.length > 0 && <details class="wp-details" open><summary>Recommended actions</summary><ul style={{ margin: "0 0 0 18px", padding: 0 }}>{a.recommended_actions.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
        </>
      )}
      {d.cisaInfo && <CisaSection info={d.cisaInfo} />}
      {d.classification && <Classification c={d.classification} />}
      {d.classification && <Execution c={d.classification} />}
      <h3>Key signals</h3>
      {d.signals?.length ? d.signals.map((s, i) => (
        <div class="wp-sig" key={i}><span class="sev">{s.pillar || "signal"} {"\u00b7"} sev {s.severity ?? "?"}</span><span><b>{sigLabel(s.kind)}</b>{s.text ? `: ${s.text}` : ""}</span></div>
      )) : <div class="wp-muted wp-small">None: the session matched the baseline.</div>}
      <h3>Matched patterns</h3>
      {d.matched_patterns?.length ? d.matched_patterns.map((m) => <PatternEvidence key={m.id} m={m} />)
        : <div class="wp-muted wp-small">No library pattern matched.</div>}
      <TrafficBlock t={sessionTraffic(d)} multiClient={d.classification?.execution?.react?.reason === "multi_client"} />
      {d.timing && <>
        <h3>Timing</h3>
        <dl class="wp-kv"><dt>Shape</dt><dd>{d.timing.shape}</dd><dt>Think time (median)</dt><dd>{fmtNum(d.timing.think_p50, 2)} s</dd>
          <dt>Period</dt><dd>{d.timing.period_s ? `${fmtNum(d.timing.period_s)} s \u00b1 ${fmtNum(d.timing.jitter_s)} s` : "none"}</dd></dl>
      </>}
      {(d.stages && Object.keys(d.stages).length > 0) && <>
        <h3>Attack stages</h3>
        <div class="wp-ev">{Object.entries(d.stages).map(([s, v]) => <span class="wp-tag" key={s}>{stageLabel(s)} {typeof v === "number" ? fmtNum(v, 1) : ""}</span>)}</div>
      </>}
      {d.motifs?.length > 0 && <>
        <h3>Motifs</h3>
        <div class="wp-table-wrap"><table class="wp-table"><thead><tr><th>Motif</th><th>Kind</th><th class="num">Count</th><th class="num">Shared by</th><th>Novel</th></tr></thead>
          <tbody>{d.motifs.map((m, i) => <tr key={i}><td class="wp-mono" style={{ overflowWrap: "anywhere" }}>{m.motif}</td><td>{m.kind}</td><td class="num">{m.count}</td><td class="num">{m.shared_by}</td><td>{m.novel === null ? <span class="wp-muted" title="No baseline was used">not compared</span> : m.novel ? "yes" : ""}</td></tr>)}</tbody></table></div>
      </>}
      {d.related?.length > 0 && <>
        <h3>Related sessions</h3>
        <div class="wp-ev">{d.related.map((r) => <button key={r} class="wp-link wp-mono" type="button" onClick={() => onOpen?.(r)}>{r}</button>)}</div>
      </>}
      <h3>Fingerprint (what was embedded)</h3>
      <pre class="wp-pre">{d.fingerprint || d.text || "\u2013"}</pre>
      {nb && <>
        <h3>Nearest baseline sessions</h3>
        <Neighbours title="Any entity" hits={nb.any} onOpen={onOpen} />
        <Neighbours title="Same entity (own history)" hits={nb.same_entity || nb.same} onOpen={onOpen} />
        <Neighbours title="Other entities" hits={nb.other_entities || nb.other} onOpen={onOpen} />
      </>}
      {edges.length > 0 && <>
        <h3>Requests by route ({fmtNum(edges.length)})</h3>
        <VirtualTable columns={EDGE_COLUMNS} rows={edges} height={Math.min(320, 30 * (edges.length + 1) + 2)} rowKey={(r) => `${r.category}|${r.host}|${r.method}|${r.route}`} label="Requests by route" />
      </>}
      {d.features?.ua_families && <div class="wp-small wp-muted" style={{ marginTop: "8px" }}>User agents: {Object.entries(d.features.ua_families).map(([k, v]) => `${k} \u00d7${v}`).join(", ")}</div>}
    </div>
  );
}

export const SessionCard = (props) => (
  <Card style={{ position: "sticky", top: "calc(var(--wp-top-h, 96px) + 8px)", maxHeight: "calc(100vh - var(--wp-top-h, 96px) - 16px)", overflow: "auto" }}>
    {props.loading && !props.detail ? <div class="wp-muted">Loading{"\u2026"}</div> : <SessionPanel {...props} />}
  </Card>
);

export { FamilyTag };
