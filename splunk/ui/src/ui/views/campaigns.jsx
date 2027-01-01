// Campaigns (DESIGN.md 13.4): the timeline across days, campaigns and networks with extra-source
// kill-chain events, the kill chain of the selected campaign, and the campaign table.
import { Fragment } from "preact";
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, useAsync, ErrorNote, Empty, PatternName } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { KillChain } from "../components/KillChain.jsx";
import { Chart, campaignTimelineOption, SESSIONS } from "../charts.jsx";
import { fmtNum, fmtTime, plural } from "../format.js";
import { SIG_KEY, patternLabel, fullChainLabel, FULL_CHAIN_NOTE, execCell, AI_LABEL, AI_SHORT, EXEC_LABEL, CAMPAIGN_EXEC_NOTE, CLAIMS_NOTE, claimsText, ARTEX_NOTE } from "../labels.js";
import { CisaBadge, CisaSection, cisaTitle } from "../components/CisaBadge.jsx";

const yes = (b) => (b ? "yes" : "");
/** The IP allow-list column (DESIGN.md 29, R1): campaigns are never hidden, only badged */
const AL_COL = { key: "allowlist", label: "Allow-listed", width: 120, sortable: false,
  render: (r) => (r.allowlist ? <span class={`wp-tag wp-al-badge${r.allowlist.conflict ? " conflict" : ""}`} data-testid="camp-al">{r.allowlist.conflict ? "\u26a0 " : ""}{fmtNum(r.allowlist.ips)} {r.allowlist.ips === 1 ? "member" : "members"}</span> : ""),
  title: (r) => (r.allowlist ? `${fmtNum(r.allowlist.ips)} member addresses are on the IP allow-list${r.allowlist.conflict ? "; at least one is a conflict (CISA, threat intel or kill chain)" : ""}. Campaigns are never hidden by the allow-list.` : "") };
/** "2 workers (1 strong), 1 name" of a campaign's ARTEX roll-up (counts) */
export function artexCampText(a) {
  const w = Number(a?.workers) || 0, st = Number(a?.strong) || 0, n = Number(a?.names) || 0, g = Number(a?.generic) || 0;
  const parts = [];
  if (w) parts.push(`${w} ${w === 1 ? "worker" : "workers"}${st ? ` (${st} strong)` : ""}`);
  if (n) parts.push(`${n} ${n === 1 ? "name" : "names"}`);
  if (g) parts.push(`${g} generic`);
  // every member address is on the IP allow-list: authorised testing, like a cisa_authorized hit
  return (parts.join(", ") || "none") + (a?.allowlisted ? " (authorised testing: allow-listed)" : "");
}

/** The campaign's marks: the Workers link and the host-layout lines (design 0.1.7 6.6) */
function CampaignMarks({ c }) {
  const { api, run, openWorkers } = useContext(Ctx);
  const can = !!run && api.can("artex") && !!c.artex;
  const q = useAsync(() => (can ? api.q("artex", { campaign: c.id }) : null), [run?.runId, c.id, can]);
  if (!can) return null;
  const v = q.data;
  return (
    <div data-testid="camp-marks">
      <h3>ARTEX marks</h3>
      <p class="wp-small" style={{ margin: "0 0 4px" }}>{artexCampText(c.artex)}. <span class="wp-muted">{ARTEX_NOTE}</span></p>
      {v?.available && v.layout.length > 0 && <ul class="wp-small" data-testid="camp-layout" style={{ margin: "0 0 4px 18px", padding: 0 }}>{v.layout.map((l, i) => <li key={i}>{l.text}</li>)}</ul>}
      <button class="wp-btn sm" type="button" data-testid="camp-workers" onClick={() => openWorkers({ campaign: c.id })}>Open its workers</button>
    </div>
  );
}

const COLUMNS = [
  { key: "id", label: "Campaign", width: 82, render: (r) => <span class="wp-mono">{r.id}</span> },
  { key: "status", label: "Status", width: 70 },
  { key: "new", label: "New", width: 46, render: (r) => (r.new === null ? <span class="wp-muted" title="Not compared: no baseline was used (campaigns from this run only)">n/a</span> : yes(r.new)) },
  { key: "exec", label: "Execution", width: 118, render: (r) => (r.classification ? execCell(r.classification) : yes(r.agentic) && "adaptive"),
    title: (r) => (r.classification ? `${r.classification.statement} ${CAMPAIGN_EXEC_NOTE}` : r.agentic ? "Adaptive automation; AI involvement unconfirmed" : "") },
  { key: "ai", label: "AI", width: 92, render: (r) => <span class={r.classification?.ai === "confirmed" ? "" : "wp-muted"}>{AI_SHORT[r.classification?.ai || "unconfirmed"]}</span>,
    title: (r) => AI_LABEL[r.classification?.ai || "unconfirmed"] },
  { key: "cisa", label: "CISA", width: 104, render: (r) => (r.cisa ? <CisaBadge c={r.cisa} compact /> : ""), title: (r) => (r.cisa ? cisaTitle(r.cisa) : "no CISA rule indicator") },
  { key: "chain", label: "Chain", width: 120, render: (r) => (r.kill_chain ? (r.kill_chain.full_chain ? fullChainLabel(r.kill_chain, true) : "partial") : ""),
    title: (r) => (r.kill_chain?.full_chain_observed ? FULL_CHAIN_NOTE.observed : r.kill_chain?.full_chain_inferred ? FULL_CHAIN_NOTE.inferred : "") },
  { key: "patterns", label: "Patterns", width: 190, grow: true, title: (r) => Object.keys(r.patterns || {}).map(patternLabel).join(", "), render: (r) => Object.keys(r.patterns || {}).map((p, i) => <span key={p}>{i ? ", " : ""}<PatternName id={p} /></span>) },
  { key: "artex", label: "ARTEX", width: 130, sortable: false, render: (r) => (r.artex ? <span data-testid="camp-artex">{artexCampText(r.artex)}</span> : <span class="wp-muted">{"\u2013"}</span>),
    title: (r) => (r.artex ? `${artexCampText(r.artex)}. ${ARTEX_NOTE}` : "no ARTEX mark") },
  { key: "days", label: "Days", width: 50, num: true, render: (r) => fmtNum((r.days || []).length) },
  { key: "sessions", label: "Sessions", width: 80, num: true, render: (r) => fmtNum(r.sessions) },
  { key: "entities", label: "Entities", width: 72, num: true, render: (r) => fmtNum(r.entities) },
  { key: "networks", label: "Networks", width: 82, num: true, render: (r) => fmtNum(r.networks) },
  { key: "success", label: "Web success (status-inferred)", width: 200, grow: true, render: (r) => Object.entries(r.success || {}).map(([k, v]) => `${k} ${v}`).join(", ") },
  { key: "max_risk", label: "Max risk", width: 76, num: true },
  { key: "first_seen", label: "First seen", width: 160, render: (r) => fmtTime(r.first_seen) },
];

/** campaigns[].classification (DESIGN.md 13.14 F.5): the statement, the execution mix of the member
 * sessions, coordination, AI tooling recorded by host telemetry and client claims */
function CampaignClassification({ cl }) {
  const co = cl.coordination || {};
  return (
    <div data-testid="camp-cls">
      <h3>Classification</h3>
      <p class="wp-small" style={{ margin: "0 0 4px" }}><b>{cl.statement}</b></p>
      <p class="wp-small wp-muted" style={{ margin: "0 0 6px" }}>{CAMPAIGN_EXEC_NOTE}</p>
      <dl class="wp-kv">
        <dt>Member sessions</dt><dd>{Object.entries(cl.exec_mix || {}).map(([k, n]) => `${EXEC_LABEL[k] || k} ${fmtNum(n)}`).join(", ") || "none"}
          {cl.unknown_share !== null && cl.unknown_share !== undefined ? ` (unknown ${fmtNum(100 * cl.unknown_share, 1)}%)` : ""}</dd>
        {(cl.labels || []).map((l) => <Fragment key={l.label}><dt>{EXEC_LABEL[l.label] || l.label}</dt>
          <dd>{l.confidence} {"\u00b7"} {l.because.join("; ")}<div class="wp-muted">{l.caveat}</div></dd></Fragment>)}
        <dt>Coordination</dt><dd>{plural(co.entities, "entity", "entities")} in {plural(co.networks, "network")}; up to {fmtNum(co.sess_overlap_max)} sessions at once
          {co.seq_repeat_share !== null && co.seq_repeat_share !== undefined ? `; ${fmtNum(co.seq_repeat)} repeat one request sequence (${fmtNum(co.seq_rep_networks)} networks)` : ""}
          {co.rotate_after_limit ? `; ${fmtNum(co.rotate_after_limit)} limit events followed by another member within the rotation window` : ""}</dd>
        <dt>AI tooling</dt><dd>{cl.tooling?.length ? cl.tooling.map((t, i) => <div key={i} class="wp-mono">{fmtTime(t.ts)} {t.source} on {t.host || "?"}: {t.ids.join(", ")}</div>)
          : <span class="wp-muted">{AI_LABEL[cl.ai] || "AI involvement unconfirmed"}</span>}</dd>
      </dl>
      {cl.claims?.length > 0 && <div class="wp-small wp-muted" data-testid="camp-claims">{CLAIMS_NOTE} {claimsText(cl.claims)}</div>}
    </div>
  );
}

export function CampaignsView() {
  const { api, run, setTab, focus, setFocus, openSession, theme, showGraph, alGen = 0 } = useContext(Ctx);
  const res = useAsync(() => (run && api.can("campaigns") ? api.q("campaigns") : null), [run?.runId, alGen]);
  const [sel, setSel] = useState(focus.campaign || null);
  useEffect(() => { if (focus.campaign) { setSel(focus.campaign); setFocus((f) => ({ ...f, campaign: null })); } }, [focus.campaign]);
  const d = res.data;
  const selIdx = d && sel ? d.campaigns.findIndex((c) => c.id === sel) : -1;
  const option = useMemo(() => (d && d.campaigns.length ? campaignTimelineOption({ timeline: d.timeline, campaigns: d.campaigns, selected: selIdx >= 0 ? selIdx : null }) : null), [d, theme, selIdx]);
  const cols = useMemo(() => {
    const c0 = d?.campaigns.some((x) => x.artex) ? COLUMNS : COLUMNS.filter((x) => x.key !== "artex");
    const c = d?.campaigns.some((x) => x.cisa) ? c0 : c0.filter((x) => x.key !== "cisa");
    return d?.campaigns.some((x) => x.allowlist) ? [...c.slice(0, 2), AL_COL, ...c.slice(2)] : c;
  }, [d]);
  if (!run) return <NoRun setTab={setTab} what="The campaigns view" />;
  if (!api.can("campaigns")) return <Empty title="Campaigns are not available">The browser engine does not serve campaigns for this run yet.</Empty>;
  if (!d) return <div><ErrorNote error={res.error} />{!res.error && <div class="wp-muted">Loading{"\u2026"}</div>}</div>;
  const c = selIdx >= 0 ? d.campaigns[selIdx] : null;
  const onChart = (p) => {
    if (p.seriesName === SESSIONS) openSession(d.timeline.dots.sid[p.value[3]]);
    else if (Array.isArray(p.value) && typeof p.value[1] === "number") setSel(d.timeline.lanes[p.value[1]]);
  };
  return (
    <div class="wp-grid">
      <Card title={`Campaign timeline (${fmtNum(d.campaigns.length)} campaigns)`}
        sub="One lane per campaign, highest risk first. Dots are sessions of this run (sized by requests, coloured by network); grey ticks are days the campaign was active in the baseline; diamonds are kill-chain events from Defender, Key Vault, Entra and Graph; shaded bands are the stages of adaptive-automation campaigns. Click a dot to open the session, a lane to select the campaign.">
        {option ? <Chart option={option} height={Math.max(220, 26 * d.campaigns.length + 100)} label="Campaign timeline" onClick={onChart} />
          : <div class="wp-muted">No campaigns in this run.</div>}
      </Card>
      {c && <Card title={`Campaign ${c.id}`} actions={<>
          <button class="wp-btn sm" type="button" onClick={() => { setFocus((f) => ({ ...f, filter: { campaign: c.id } })); setTab("anomalies"); }}>Open its anomalies</button>
          <button class="wp-btn sm" type="button" onClick={() => showGraph({ scope: "campaign", campaign: c.id })}>Show in graph</button>
          <button class="wp-btn sm" type="button" onClick={() => setSel(null)}>Close</button></>}
        sub={`${c.new === null ? "New or seen before: not compared (no baseline; campaigns from this run only)" : c.new ? "New" : "Seen before"}${c.classification ? `, ${campaignExecAi(c.classification)}` : c.agentic ? ", adaptive automation (AI involvement unconfirmed)" : ""}${c.machine_speed ? ", machine speed" : ""}. ${plural(c.sessions, "session")} from ${plural(c.entities, "entity", "entities")} in ${plural(c.networks, "network")} over ${plural((c.days || []).length, "day")} (${fmtTime(c.first_seen)} \u2192 ${fmtTime(c.last_seen)}).`}>
        {c.classification && <CampaignClassification cl={c.classification} />}
        <h3>Kill chain</h3>
        <KillChain campaign={c} />
        {c.cisaInfo && <CisaSection info={c.cisaInfo} title="CISA ARTEX indicators of the campaign" />}
        <CampaignMarks c={c} />
        <h3>Signature</h3>
        <p class="wp-small wp-muted" style={{ margin: "0 0 6px" }}>What the campaign's sessions share; sessions with the same signature are grouped into this campaign.</p>
        <dl class="wp-kv">{Object.entries(c.signature || {}).map(([k, v]) => <Fragment key={k}><dt title={`signature key ${k}`}>{SIG_KEY[k] || k}</dt>
          <dd class={k === "P" ? "" : "wp-mono"} title={k === "P" ? String(v) : undefined}>{k === "P" ? patternLabel(String(v)) : String(v)}</dd></Fragment>)}</dl>
        <h3>Hosts and networks</h3>
        <div class="wp-small">{Object.entries(c.hosts || {}).map(([h, n]) => `${h} (${n})`).join(", ")}</div>
        <div class="wp-small wp-mono" style={{ marginTop: "4px" }}>{(c.sample_networks || []).slice(0, 12).join(", ")}{(c.sample_networks || []).length > 12 ? " \u2026" : ""}</div>
        <h3>Sessions in this run</h3>
        <div class="wp-ev">{(c.live_sessions || []).slice(0, 50).map((s) => <button key={s} class="wp-link wp-mono wp-small" type="button" onClick={() => openSession(s)}>{s}</button>)}</div>
      </Card>}
      <Card title="Campaigns" sub="Select a row to see its kill chain.">
        <VirtualTable columns={cols} rows={d.campaigns} rowKey={(r) => r.id} selectedKey={sel} onRowClick={(r) => setSel(r.id)} height={Math.min(420, 30 * (d.campaigns.length + 1) + 2)} label="Campaigns" />
        {d.unlinked?.length > 0 && <p class="wp-small wp-muted">{fmtNum(d.unlinked.length)} extra-source episodes joined no campaign.</p>}
      </Card>
    </div>
  );
}

/** "Adaptive automation, AI involvement unconfirmed"; an AI-suspected primary is not repeated */
function campaignExecAi(cl) {
  const p = EXEC_LABEL[cl.primary] || cl.primary, ai = AI_LABEL[cl.ai] || "";
  return !ai || ai === p ? p : `${p}, ${ai}`;
}
