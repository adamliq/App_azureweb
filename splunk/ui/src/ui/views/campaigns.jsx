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
import { SIG_KEY, patternLabel, fullChainLabel, FULL_CHAIN_NOTE } from "../labels.js";
import { CisaBadge, CisaSection, cisaTitle } from "../components/CisaBadge.jsx";

const yes = (b) => (b ? "yes" : "");
const COLUMNS = [
  { key: "id", label: "Campaign", width: 82, render: (r) => <span class="wp-mono">{r.id}</span> },
  { key: "status", label: "Status", width: 70 },
  { key: "new", label: "New", width: 46, render: (r) => yes(r.new) },
  { key: "agentic", label: "Adaptive", width: 64, render: (r) => yes(r.agentic), title: (r) => (r.agentic ? "Adaptive automation; AI involvement unconfirmed" : "") },
  { key: "cisa", label: "CISA", width: 104, render: (r) => (r.cisa ? <CisaBadge c={r.cisa} compact /> : ""), title: (r) => (r.cisa ? cisaTitle(r.cisa) : "no CISA rule indicator") },
  { key: "chain", label: "Chain", width: 120, render: (r) => (r.kill_chain ? (r.kill_chain.full_chain ? fullChainLabel(r.kill_chain, true) : "partial") : ""),
    title: (r) => (r.kill_chain?.full_chain_observed ? FULL_CHAIN_NOTE.observed : r.kill_chain?.full_chain_inferred ? FULL_CHAIN_NOTE.inferred : "") },
  { key: "patterns", label: "Patterns", width: 190, grow: true, title: (r) => Object.keys(r.patterns || {}).map(patternLabel).join(", "), render: (r) => Object.keys(r.patterns || {}).map((p, i) => <span key={p}>{i ? ", " : ""}<PatternName id={p} /></span>) },
  { key: "days", label: "Days", width: 50, num: true, render: (r) => fmtNum((r.days || []).length) },
  { key: "sessions", label: "Sessions", width: 80, num: true, render: (r) => fmtNum(r.sessions) },
  { key: "entities", label: "Entities", width: 72, num: true, render: (r) => fmtNum(r.entities) },
  { key: "networks", label: "Networks", width: 82, num: true, render: (r) => fmtNum(r.networks) },
  { key: "success", label: "Success", width: 200, grow: true, render: (r) => Object.entries(r.success || {}).map(([k, v]) => `${k} ${v}`).join(", ") },
  { key: "max_risk", label: "Max risk", width: 76, num: true },
  { key: "first_seen", label: "First seen", width: 160, render: (r) => fmtTime(r.first_seen) },
];

export function CampaignsView() {
  const { api, run, setTab, focus, setFocus, openSession, theme, showGraph } = useContext(Ctx);
  const res = useAsync(() => (run && api.can("campaigns") ? api.q("campaigns") : null), [run?.runId]);
  const [sel, setSel] = useState(focus.campaign || null);
  useEffect(() => { if (focus.campaign) { setSel(focus.campaign); setFocus((f) => ({ ...f, campaign: null })); } }, [focus.campaign]);
  const d = res.data;
  const selIdx = d && sel ? d.campaigns.findIndex((c) => c.id === sel) : -1;
  const option = useMemo(() => (d && d.campaigns.length ? campaignTimelineOption({ timeline: d.timeline, campaigns: d.campaigns, selected: selIdx >= 0 ? selIdx : null }) : null), [d, theme, selIdx]);
  const cols = useMemo(() => (d?.campaigns.some((x) => x.cisa) ? COLUMNS : COLUMNS.filter((x) => x.key !== "cisa")), [d]);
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
        sub={`${c.new ? "New" : "Seen before"}${c.agentic ? ", adaptive automation (AI involvement unconfirmed)" : ""}${c.machine_speed ? ", machine speed" : ""}. ${plural(c.sessions, "session")} from ${plural(c.entities, "entity", "entities")} in ${plural(c.networks, "network")} over ${plural((c.days || []).length, "day")} (${fmtTime(c.first_seen)} \u2192 ${fmtTime(c.last_seen)}).`}>
        <h3>Kill chain</h3>
        <KillChain campaign={c} />
        {c.cisaInfo && <CisaSection info={c.cisaInfo} title="CISA ARTEX indicators of the campaign" />}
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
