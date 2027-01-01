// Investigate (splunk/DESIGN.md 22.8): everything the open run knows about one IP, a range, an
// entity or a text, with no new computation. A summary, every matching session (anomalous or
// not, with its /24 or /64 context) in a virtual table that opens the session panel, the
// entities, the kill chain of its campaigns, and the ways on: the graph, the raw events in
// Splunk search, and a targeted analysis of the address over a longer window.
import { AiFidelityCard } from "../components/AiFidelity.jsx";
import { Fragment } from "preact";
import { useCallback, useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, Verdict, Risk, TypeChips, CopyButton, ErrorNote, EntityCell, InvestigateButton, useAsync } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { SessionCard } from "../components/SessionPanel.jsx";
import { KillChain } from "../components/KillChain.jsx";
import { SearchBox } from "../components/SearchBox.jsx";
import { IpMetrics, addressOf } from "../components/IpMetrics.jsx";
import { IpTimelapse } from "../components/IpTimelapse.jsx";
import { ContextPanel } from "../components/ContextPanel.jsx";
import { fmtNum, fmtScore, fmtTime, plural } from "../format.js";
import { VERDICT_LABEL, VERDICTS, KIND_LABEL, sigLabel, patternLabel, targetError, fullChainLabel, execCell, attackTitle, EXEC_LABEL,
  EXEC_SHORT, TIER_LABEL, AI_LABEL } from "../labels.js";
import { AttackCell } from "./anomalies.jsx";
import { rawEventsSpl } from "../env.js";
import { summarise, investigateQuery, targetOfQuery, checkTarget, whyNoTarget, analyseLabel } from "../model/lookup.js";
import { SEARCH_MIN_PREFIX } from "../../engine/target.js";
import { CisaBadge, cisaTitle } from "../components/CisaBadge.jsx";
import { cisaRank } from "../model/cisa.js";
import { AllowlistBanner } from "../components/Allowlist.jsx";
import { ArtexIpCard, ConfChip, workerWhy, sourcesText, spanText } from "../components/Marks.jsx";
import { isMarkQuery } from "../model/artex.js";
import { ARTEX_NOTE, ARTEX_CISA_NOTE, NAME_BECAUSE } from "../labels.js";

const KIND_TEXT = { ip: "IP address", cidr: "Address range", entity: "Entity", text: "Text search" };
const KIND_NOUN = { ip: "the IP address", cidr: "the range", entity: "the entity", text: "the text" };
const KIND_PHRASE = { ip: "this IP address", cidr: "this range", entity: "this entity", text: "the matching entities" };
const SCOPE_TEXT = { ip: "this IP", cidr: "in range", entity: "this entity", text: "match", net: "same network" };
const SUMMARY_LIMIT = 5000;

/** The CISA summary of the search's own sessions: the strongest, and how many sessions hit. */
export function cisaOfSessions(columns, cisaBySid) {
  if (!columns || !cisaBySid?.size) return null;
  let best = null, n = 0;
  columns.session_id.forEach((sid, i) => {
    const c = columns.scope[i] === "net" ? null : cisaBySid.get(sid);
    if (!c) return;
    n++;
    if (!best || cisaRank(c) > cisaRank(best)) best = c;
  });
  return best ? { best, sessions: n } : null;
}

function sessionColumns(onInvestigate, current, cisaBySid) {
  return [
    { key: "risk", label: "Risk", width: 80, num: true, render: (r) => <Risk score={r.risk} /> },
    { key: "entity", label: "Entity", width: 210, render: (r) => <EntityCell entity={r.entity} onInvestigate={investigateQuery(r.entity) === current ? null : onInvestigate} /> },
    { key: "scope", label: "Scope", width: 110, render: (r) => <span class={`wp-tag${r.scope === "net" ? "" : " own"}`}>{SCOPE_TEXT[r.scope] || r.scope}</span>,
      title: (r) => (r.scope === "net" ? "Same /24 (or /64) network, or a network entity that covers the address" : "Matches the search") },
    { key: "verdict", label: "Verdict", width: 132, render: (r) => <Verdict verdict={r.verdict} />, title: (r) => VERDICT_LABEL[r.verdict] || "not an anomaly" },
    { key: "anomaly", label: "Result", width: 96, render: (r) => <TypeChips types={r.types} />, title: (r) => (r.types || []).join(", ") || "normal" },
    { key: "attack", label: "Attack", width: 156, render: (r) => <AttackCell a={r.cls} />, title: (r) => attackTitle(r.cls) },
    { key: "exec", label: "Execution", width: 124, render: (r) => (r.cls ? <span>{execCell({ p: r.cls.p, l: r.cls.conf ? [`${r.cls.p}:${r.cls.conf[0]}`] : [] })}</span> : <span class="wp-muted">{"\u2013"}</span>),
      title: (r) => (r.cls ? `${EXEC_LABEL[r.cls.p] || r.cls.p}${r.cls.conf ? ` (${r.cls.conf})` : ""}; ${AI_LABEL[r.cls.ai] || ""}. Per session; changes no score or verdict.` : "not classified in this report") },
    ...(cisaBySid?.size ? [{ key: "cisa", label: "CISA", width: 104, sortable: false, render: (r) => { const c = cisaBySid.get(r.session_id); return c ? <CisaBadge c={c} compact /> : ""; },
      title: (r) => { const c = cisaBySid.get(r.session_id); return c ? cisaTitle(c) : "no CISA rule indicator"; } }] : []),
    { key: "start", label: "Start (UTC)", width: 150, render: (r) => fmtTime(r.start) },
    { key: "end", label: "End (UTC)", width: 150, render: (r) => fmtTime(r.end) },
    { key: "requests", label: "Requests", width: 80, num: true, render: (r) => fmtNum(r.requests) },
    { key: "nn_score", label: "NN sim.", width: 70, num: true, render: (r) => fmtScore(r.nn_score) },
    { key: "pattern", label: "Top pattern", width: 170, grow: true, sortable: false, render: (r) => (r.pattern ? patternLabel(r.pattern) : <span class="wp-muted">{"\u2013"}</span>), title: (r) => (r.pattern ? patternLabel(r.pattern) : "") },
    { key: "campaign", label: "Campaign", width: 84, sortable: false, render: (r) => r.campaign || "" },
  ];
}

/** The window a targeted analysis over a longer period starts with: the 7 days up to the run's end. */
function longerWindow(win) {
  const end = win?.end ? Date.parse(win.end) : NaN;
  if (!Number.isFinite(end)) return null;
  const hour = 3600e3;
  const e = Math.ceil(end / hour) * hour;
  return { earliest: Math.floor((e - 7 * 24 * hour) / 1000), latest: Math.floor(e / 1000) };
}

/** "AS64500 (801)" from a {key: count} map of the session features, or null. */
const countsText = (m) => {
  const e = Object.entries(m || {}).filter(([k]) => k && k !== "~other");
  return e.length ? e.sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, n]) => `${k} (${fmtNum(n)})`).join(", ") : null;
};

/** The host filter's chip: "Resource shop-web (hosts a, b)" with a clear button. */
export function hostChipText(name, hosts) {
  const hs = (hosts || []).map(String);
  return `${name ? `Resource ${name} ` : ""}(${hs.length === 1 ? "host" : "hosts"} ${hs.join(", ")})`;
}
function HostChip({ hosts, name, onClear }) {
  if (!hosts) return null;
  return (
    <div class="wp-row" style={{ margin: "0 0 8px" }}>
      <span class="wp-tag own wp-chip wp-break" data-testid="inv-hosts" title="Only the sessions with a request to one of these hosts (a session lists its 25 busiest edges: a host beyond them is not matched)">{hostChipText(name, hosts)}
        <button class="wp-iconbtn x" type="button" aria-label="Clear the host filter" onClick={onClear}>{"\u2715"}</button></span>
    </div>
  );
}

function NoQuery({ onSearch, run }) {
  const t = run?.target;
  return (
    <Card title="Investigate an address or entity">
      <p class="sub">Look an IP address (<span class="wp-mono">203.0.113.150</span>), a range (<span class="wp-mono">203.0.113.0/24</span>), an entity id (<span class="wp-mono">ip:</span>, <span class="wp-mono">net:</span>, <span class="wp-mono">key:</span>, <span class="wp-mono">user:</span>, <span class="wp-mono">origin:</span>) or a text up in the open run: every session it had, anomalous or not, its network neighbours, patterns, campaigns and kill chain. Press <kbd class="key">/</kbd> anywhere to search from the header.</p>
      <SearchBox onSearch={onSearch} shortcut={false} testid="inv-search" big value={t ? (t.query || []).join(" ") : ""} />
    </Card>
  );
}

/** Investigate: an address, range, entity or text, or an ARTEX pivot (worker:, name:) */
export function InvestigateView() {
  const { focus } = useContext(Ctx);
  return isMarkQuery(focus.lookup || "") ? <MarkLookupView query={focus.lookup} /> : <LookupView />;
}

/**
 * The `worker:i314` / `name:<token>` pivot (design 0.1.7 section 14): the addresses, sessions,
 * sources and campaigns of the mark, and the rest of what those addresses did (most of an
 * agent's requests carry no name). A lead, never attribution.
 */
function MarkLookupView({ query }) {
  const { api, run, setTab, investigate, openCampaign, openSession, openWorkers } = useContext(Ctx);
  const can = !!run && api.can("artexLookup");
  const q = useAsync(() => (can ? api.q("artexLookup", { query }) : null), [query, run?.runId, can]);
  const d = q.data;
  if (!run) return <Empty title="No analysis is open">Search looks <span class="wp-mono wp-break">{query}</span> up in an open analysis: open or run one on the <button class="wp-link" type="button" onClick={() => setTab("data")}>Data</button> tab.</Empty>;
  if (!can) return <Empty title="Mark search is not available">This run cannot answer worker: or name: searches.</Empty>;
  if (q.error) return <ErrorNote error={q.error} />;
  if (!d) return <div class="wp-muted">Searching{"\u2026"}</div>;
  if (!d.ok) return <div class="wp-grid"><div class="wp-banner error wp-break" role="alert">That search is not valid: {d.message}</div><NoQuery onSearch={investigate} run={run} /></div>;
  const title = <><span class="wp-mono wp-break">{d.kind}:{d.value}</span> <span class="wp-tag">{d.kind === "worker" ? "worker ID" : "name token"}</span></>;
  if (!d.available) return <div class="wp-grid"><Card title={title}><p data-testid="inv-mark-none">This report has no ARTEX marks (it predates webprint 0.1.7).</p></Card></div>;
  if (!d.found) {
    return (<div class="wp-grid"><Card title={title} sub={ARTEX_NOTE}>
      <p data-testid="inv-mark-none" class="wp-break">No {d.kind === "worker" ? "worker ID" : "name token"} <span class="wp-mono">{d.value}</span> in this run's ingested fields. Absence is not evidence.</p>
      <div class="wp-row"><button class="wp-btn sm" type="button" onClick={() => setTab("workers")}>Open Workers</button></div>
      <div style={{ marginTop: "12px" }}><SearchBox onSearch={investigate} shortcut={false} testid="inv-search" value={query} /></div></Card></div>);
  }
  const hits = [...d.workers, ...d.names];
  return (
    <div class="wp-grid" data-testid="inv-mark">
      <Card title={title} sub={ARTEX_NOTE} actions={<button class="wp-btn sm" type="button" data-testid="inv-mark-workers" onClick={() => openWorkers(d.ips.length === 1 ? { ip: d.ips[0].ip } : {})}>Open in Workers</button>}>
        <dl class="wp-kv" data-testid="inv-mark-summary">
          {d.workers.map((w) => <Fragment key={w.id}><dt>Confidence</dt><dd><ConfChip conf={w.conf} /> <span class="wp-small">{workerWhy(w)}</span>{w.authorized ? <span class="wp-tag"> authorised tester</span> : ""}</dd></Fragment>)}
          {d.names.map((t) => <Fragment key={t.class}><dt>Class</dt><dd><span class="wp-mono">{t.class}</span> <ConfChip conf={t.conf} /> <span class="wp-small">{fmtNum(t.count)} hits{(t.because || []).length ? `; ${t.because.map((b) => NAME_BECAUSE[b] || b).join(", ")}` : ""}; literals {(t.literals || []).join(", ")}</span>{t.authorized ? <span class="wp-tag"> authorised tester</span> : ""}</dd></Fragment>)}
          <dt>Seen</dt><dd>{hits.map(spanText).join("; ")}</dd>
          <dt>Sources</dt><dd>{sourcesText(d.sources) || "\u2013"}</dd>
          <dt>Campaigns</dt><dd data-testid="inv-mark-campaigns">{d.campaigns.length ? d.campaigns.map((c, i) => <span key={c}>{i ? ", " : ""}<button class="wp-link wp-mono" type="button" onClick={() => openCampaign(c)}>{c}</button></span>) : <span class="wp-muted">none</span>}</dd>
        </dl>
        {d.notes.map((n) => <p key={n} class="wp-small" style={{ margin: "6px 0 0" }}>{n}</p>)}
        <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }}>{ARTEX_CISA_NOTE}</p>
      </Card>
      <Card title={`Addresses (${fmtNum(d.ips.length)})`} sub="Every address that carried the mark; Investigate one for the rest of what it did.">
        <div class="wp-table-wrap"><table class="wp-table" aria-label="Addresses with the mark" data-testid="inv-mark-ips"><thead><tr><th>Address</th><th>Verdict</th><th class="num">Max risk</th><th class="num">Sessions</th><th class="num">Requests</th><th>Pivot</th></tr></thead>
          <tbody>{d.ips.map((x) => <tr key={x.ip}><td class="wp-mono">{x.ip}{x.allowlisted ? <span class="wp-tag wp-al-badge">allow-listed</span> : ""}</td>
            <td>{x.verdict ? <Verdict verdict={x.verdict} /> : <span class="wp-muted">not listed</span>}</td><td class="num">{x.risk !== null ? <Risk score={x.risk} /> : "\u2013"}</td>
            <td class="num">{x.sessions ?? "\u2013"}</td><td class="num">{x.requests !== null ? fmtNum(x.requests) : "\u2013"}</td>
            <td><button class="wp-btn sm" type="button" data-testid="inv-mark-ip" onClick={() => investigate(x.ip)}>Investigate</button></td></tr>)}</tbody></table></div>
      </Card>
      <Card title={`The rest of what these addresses did (${fmtNum(d.sessionsTotal)} sessions)`} sub="Every session of these addresses in the run, not only the requests that carried the mark.">
        {d.sessions.length ? <div class="wp-table-wrap" style={{ maxHeight: "420px" }}><table class="wp-table" aria-label="Sessions of the addresses" data-testid="inv-mark-sessions">
          <thead><tr><th>Session</th><th>Address</th><th>Start (UTC)</th><th class="num">Requests</th><th class="num">Risk</th><th>Anomaly</th></tr></thead>
          <tbody>{d.sessions.map((x) => <tr key={x.sid} class="clickable" tabIndex={0} onClick={() => openSession?.(x.sid)} onKeyDown={(e) => { if (e.key === "Enter") openSession?.(x.sid); }}>
            <td class="wp-mono wp-small">{x.sid}</td><td class="wp-mono wp-small">{x.ip}</td><td class="wp-small">{x.start ? fmtTime(x.start) : "\u2013"}</td>
            <td class="num">{x.requests !== null ? fmtNum(x.requests) : "\u2013"}</td><td class="num">{x.risk !== null ? <Risk score={x.risk} /> : "\u2013"}</td>
            <td>{x.anomaly ? (x.verdict ? <Verdict verdict={x.verdict} /> : "yes") : <span class="wp-muted">no</span>}</td></tr>)}</tbody></table></div>
          : <p class="wp-small wp-muted">No session detail in this report.</p>}
        {d.sessionsTotal > d.sessions.length && <p class="wp-small wp-muted">The {fmtNum(d.sessions.length)} riskiest of {fmtNum(d.sessionsTotal)} sessions; Investigate an address for all of them.</p>}
      </Card>
      <Card title="Search again"><SearchBox onSearch={investigate} shortcut={false} testid="inv-search" value={query} /></Card>
    </div>
  );
}

function LookupView() {
  const { api, env, run, focus, toast, setTab, openCampaign, showGraph, investigate, analyseTarget } = useContext(Ctx);
  const query = focus.lookup || "";
  // the Assets view's host filter (DESIGN.md 27): the query's sessions with an edge on these hosts
  const hosts = Array.isArray(focus.lookupHosts) && focus.lookupHosts.length ? focus.lookupHosts : null;
  const hostKey = hosts ? hosts.join(",") : "";
  const [sort, setSort] = useState({ key: "risk", dir: "desc" });
  const [selected, setSelected] = useState(null);
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const can = !!run && api.can("lookup");
  useEffect(() => { setSelected(null); setSort({ key: "risk", dir: "desc" }); }, [query, run?.runId, hostKey]);

  // one large page for the summary (every own session up to 5000), then the table pages itself
  const res = useAsync(() => (can && query ? api.q("lookup", { query, offset: 0, limit: SUMMARY_LIMIT, sort: { key: "risk", dir: "desc" }, raw: true, ...(hosts ? { hosts } : {}) }) : null), [query, run?.runId, can, hostKey]);
  const r = res.data;
  const sum = useMemo(() => (r && !r.error ? summarise(r.sessions.columns) : null), [r]);
  const topSid = useMemo(() => {
    if (!r || r.error) return null;
    const c = r.sessions.columns;
    const i = c.scope.findIndex((s) => s !== "net");
    return i >= 0 ? c.session_id[i] : null;
  }, [r]);
  const top = useAsync(() => (topSid && api.can("session") ? api.q("session", { sessionId: topSid }) : null), [topSid, run?.runId]);

  useEffect(() => {
    if (!selected || !run) { setDetail(null); return undefined; }
    let alive = true;
    setLoading(true);
    api.q("session", { sessionId: selected })
      .then((d) => alive && setDetail(d), (e) => { if (alive) { setDetail(null); toast(e.message, "error"); } })
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [selected, run?.runId]);

  const queryKey = `${run?.runId}|${query}|${hostKey}|${sort.key}:${sort.dir}`;
  const fetchPage = useCallback((offset, limit) => api.q("lookup", { query, offset, limit, sort, ...(hosts ? { hosts } : {}) })
    .then((x) => ({ total: x.sessions.total, columns: x.sessions.columns })), [queryKey]);
  // the run's sessions with a CISA rule hit (one anomalies query; few sessions have one)
  const cisaQ = useAsync(() => (run && api.can("anomalies") && run.cisa?.hits?.sessions
    ? api.q("anomalies", { filter: { scope: "all", cisa: "any" }, offset: 0, limit: 5000 }) : null), [run?.runId]);
  const cisaBySid = useMemo(() => {
    const c = cisaQ.data?.columns;
    return c?.cisa ? new Map(c.session_id.map((sid, i) => [sid, c.cisa[i]]).filter(([, x]) => x)) : null;
  }, [cisaQ.data]);
  const columns = useMemo(() => sessionColumns(investigate, investigateQuery(query), cisaBySid), [investigate, query, cisaBySid]);
  const cisaSum = useMemo(() => (r && !r.error ? cisaOfSessions(r.sessions.columns, cisaBySid) : null), [r, cisaBySid]);

  const tgt = r ? targetOfQuery(r) : null;
  const noTgt = r ? whyNoTarget(r) : null;
  const win = r?.window || run?.window || null;
  const analyseLonger = (ips) => analyseTarget(ips, longerWindow(win));

  if (!run) {
    const tq = query ? checkTarget(investigateQuery(query)) : null;
    return (
      <div class="wp-grid">
        <Empty title="No analysis is open">
          {query ? <>Search looks <span class="wp-mono wp-break">{query}</span> up in an open analysis. </> : null}
          {tq?.ok ? <>Analyse this IP, against the baseline or from the window alone, on the <button class="wp-link" type="button" onClick={() => setTab("data")}>Data</button> tab, or build a baseline and analyse all traffic there.</>
            : <>Build a baseline and analyse traffic on the <button class="wp-link" type="button" onClick={() => setTab("data")}>Data</button> tab, or open a report file there.</>}
          {tq?.ok && <div style={{ marginTop: "10px" }}><button class="wp-btn primary" type="button" onClick={() => analyseTarget(tq.query.join(", "), null)}>Analyse this IP</button></div>}
        </Empty>
      </div>
    );
  }
  if (!can) return <Empty title="Search is not available">The browser engine does not answer searches for this run yet.</Empty>;
  if (!query) return <NoQuery onSearch={investigate} run={run} />;
  if (res.error) return <div class="wp-grid"><ErrorNote error={res.error} /><NoQuery onSearch={investigate} run={run} /></div>;
  if (!r) return <div class="wp-muted">Searching{"\u2026"}</div>;
  if (r.error) return <div class="wp-grid"><div class="wp-banner error wp-break" role="alert">That search is not valid: {targetError(r.error, SEARCH_MIN_PREFIX)}</div><NoQuery onSearch={investigate} run={run} /></div>;

  const coverageNote = r.coverage === "anomalies" ? "This report has no detail rows: only its anomalous sessions are searched." : null;
  if (!r.sessions.total) {
    return (
      <div class="wp-grid">
        <Card title={<>Nothing found for <span class="wp-mono wp-break">{query}</span></>}>
          <HostChip hosts={hosts} name={focus.lookupResourceName} onClear={() => investigate(query)} />
          <p data-testid="inv-notfound" class="wp-break">No session of this run{run.window ? ` (${fmtTime(Date.parse(run.window.start) / 1000)} \u2192 ${fmtTime(Date.parse(run.window.end) / 1000)})` : ""} matches {KIND_NOUN[r.kind] || "it"}{r.net ? ` or its network ${r.net}` : ""}. {coverageNote}</p>
          {tgt && <div class="wp-row"><button class="wp-btn primary" type="button" data-testid="inv-analyse" onClick={() => analyseLonger(tgt)}>{analyseLabel(tgt)}</button>
            <span class="wp-small wp-muted">A targeted analysis fetches only the target's web traffic, plus the window's extra sources whole (Estimate counts them).</span></div>}
          {noTgt && <p class="wp-small wp-muted" data-testid="inv-notarget">{noTgt}</p>}
          <div style={{ marginTop: "12px" }}><SearchBox onSearch={investigate} shortcut={false} testid="inv-search" value={query} /></div>
        </Card>
      </div>
    );
  }

  // the raw events: the address's terms (lookup.raw), else the entity's SPL over the sessions' span
  let raw = r.raw;
  if (!raw && r.kind === "entity" && sum?.first !== null) raw = { spl: rawEventsSpl({ entity: r.query }), earliest: Math.floor(sum.first) - 60, latest: Math.ceil(sum.last) + 60 };
  const graphEntity = sum?.entities[0] || r.graph[0]?.entity || null;
  const own = r.entities.filter((e) => e.scope !== "net");
  const ctx = r.entities.filter((e) => e.scope === "net");
  const ownCampaigns = new Set((sum?.campaigns || []).map(([id]) => id));
  const chains = r.campaigns.filter((c) => ownCampaigns.has(c.id) && c.kill_chain);
  const feats = top.data?.features || {};
  const asn = countsText(feats.asns), geo = countsText(feats.countries);
  const enrich = run.enrichment && typeof run.enrichment === "object" ? run.enrichment.status : run.enrichment;

  return (
    <div class="wp-grid split wp-inv-view">
      <div class="wp-grid" style={{ minWidth: 0 }}>
        <Card title={<><span class="wp-mono" style={{ wordBreak: "break-all" }}>{query}</span> <span class="wp-tag">{KIND_TEXT[r.kind] || r.kind}</span></>}
          actions={<>
            <button class="wp-btn sm" type="button" disabled={!graphEntity || !api.can("graph")} title={graphEntity ? `Graph scope: one entity (${graphEntity})` : "No entity to draw"}
              onClick={() => showGraph({ scope: "entity", entity: graphEntity })}>Show in graph</button>
            {raw && env.inSplunk
              ? <a class="wp-btn sm" href={env.searchUrl(raw.spl, raw.earliest, raw.latest)} target="_blank" rel="noopener" data-testid="inv-raw">Open raw events in Search</a>
              : <button class="wp-btn sm" type="button" disabled data-testid="inv-raw" title={raw ? "Available inside Splunk" : "No raw-events search for this query (an IPv6 address or range, or a text: one raw term cannot match every IPv6 spelling)"}>Open raw events in Search</button>}
            {raw && !env.inSplunk && <CopyButton label="Copy SPL" toast={toast} text={raw.spl} title={`${raw.spl} (earliest ${raw.earliest}, latest ${raw.latest})`} />}
            {tgt && <button class="wp-btn sm primary" type="button" data-testid="inv-analyse" title={`Analyse only ${tgt}, against the baseline or from the window alone, over any window`}
              onClick={() => analyseLonger(tgt)}>{analyseLabel(tgt)}</button>}
          </>}>
          {noTgt && <p class="wp-small wp-muted" data-testid="inv-notarget" style={{ margin: "0 0 8px" }}>{noTgt}</p>}
          <HostChip hosts={hosts} name={focus.lookupResourceName} onClear={() => investigate(query)} />
          {sum.sessions === 0 && <p class="wp-warntext wp-break" data-testid="inv-notfound" style={{ margin: "0 0 8px" }}>No session of <span class="wp-mono">{query}</span> itself in this run; the sessions below are its network's.</p>}
          <dl class="wp-kv wp-inv-sum" data-testid="inv-summary">
            {r.kind === "ip" && <><dt>Network</dt><dd class="wp-mono">{r.net || "\u2013"}</dd></>}
            {r.cidrs.length > 0 && r.kind !== "ip" && <><dt>Ranges</dt><dd class="wp-mono">{r.cidrs.join(", ")}</dd></>}
            {(r.kind === "ip" || r.kind === "cidr" || r.kind === "entity") && <><dt>ASN / geo</dt><dd>{asn || geo
              ? <>{asn || "ASN unknown"}{" \u00b7 "}{geo || "country unknown"}</>
              : <span class="wp-muted">unknown{enrich && enrich !== "off" ? "" : " (no ASN or geo database configured)"}</span>}</dd></>}
            <dt>First seen</dt><dd>{fmtTime(sum.first)}</dd>
            <dt>Last seen</dt><dd>{fmtTime(sum.last)}</dd>
            <dt>Sessions</dt><dd data-testid="inv-sessions">{fmtNum(sum.sessions)}{sum.context ? <span class="wp-muted"> (+{fmtNum(sum.context)} in its network)</span> : ""}{" \u00b7 "}{fmtNum(sum.requests)} requests</dd>
            <dt>Anomalies</dt><dd>{fmtNum(sum.anomalies)}{VERDICTS.filter((v) => sum.verdicts[v]).map((v) => ` \u00b7 ${fmtNum(sum.verdicts[v])} ${VERDICT_LABEL[v].toLowerCase()}`).join("")}</dd>
            <dt>Worst verdict</dt><dd data-testid="inv-verdict"><span class="wp-row" style={{ gap: "12px" }}><Verdict verdict={sum.verdict} />{sum.risk !== null && <Risk score={sum.risk} />}</span></dd>
            {sum.exec.length > 0 && <><dt>Classification</dt><dd data-testid="inv-cls">
              <span>Attack up to {(TIER_LABEL[sum.tier] || sum.tier || "\u2013").toLowerCase()} {"\u00b7"} execution {sum.exec.map(([k, n]) => `${EXEC_SHORT[k] || k} ${fmtNum(n)}`).join(", ")}{sum.ai ? ` \u00b7 ${AI_LABEL[sum.ai] || sum.ai}` : ""}</span>
              {sum.statement && <div class="wp-small" data-testid="inv-statement">Highest-risk session: {sum.statement.text}</div>}
              <div class="wp-small wp-muted">Labels are per session; these sessions can carry different labels.</div></dd></>}
            {cisaSum && <><dt>CISA ARTEX</dt><dd data-testid="inv-cisa"><CisaBadge c={cisaSum.best} showStrength /> <span class="wp-small">{plural(cisaSum.sessions, "session")} with a rule indicator; open one for the indicators.</span></dd></>}
            <dt>Patterns</dt><dd>{sum.patterns.length ? <span class="wp-ev">{sum.patterns.slice(0, 8).map(([id, n]) => <span class="wp-tag" key={id} title={id}>{patternLabel(id)} ({fmtNum(n)})</span>)}</span> : <span class="wp-muted">none</span>}</dd>
            <dt>Campaigns</dt><dd data-testid="inv-campaigns">{sum.campaigns.length ? <span class="wp-ev">{sum.campaigns.map(([id]) => {
              const c = r.campaigns.find((x) => x.id === id);
              return <span key={id} class="wp-inv-camp"><button class="wp-link wp-mono" type="button" onClick={() => openCampaign(id)} title="Open the campaign">{id}</button>
                {c?.full_chain && <span class="wp-tag full" title={`Campaign ${id} covers the full kill chain`}>{fullChainLabel(c.kill_chain)}</span>}</span>;
            })}</span> : <span class="wp-muted">none</span>}</dd>
            {r.signals.length > 0 && <><dt>Signals</dt><dd><span class="wp-ev">{r.signals.slice(0, 10).map((s) => <span class="wp-tag" key={s.kind} title={s.kind}>{sigLabel(s.kind)} ({fmtNum(s.sessions)})</span>)}</span></dd></>}
          </dl>
          {(coverageNote || r.sessions.total > SUMMARY_LIMIT) && <p class="wp-small wp-muted" style={{ margin: "8px 0 0" }}>{coverageNote}{r.sessions.total > SUMMARY_LIMIT ? ` The summary covers the ${fmtNum(SUMMARY_LIMIT)} riskiest of ${fmtNum(r.sessions.total)} sessions.` : ""}</p>}
        </Card>

        {addressOf(r) && <AllowlistBanner ip={addressOf(r)} />}
        {addressOf(r) && <AiFidelityCard ip={addressOf(r)} />}
        {addressOf(r) && <ArtexIpCard ip={addressOf(r)} />}
        <IpMetrics r={r} />
        {addressOf(r) && <ContextPanel ip={addressOf(r)} />}
        {(addressOf(r) || r.kind === "cidr") && <IpTimelapse r={r} />}

        <Card title={`Sessions (${fmtNum(r.sessions.total)})`} sub={`Every session of ${KIND_PHRASE[r.kind] || "the search"}${r.net ? ` and of its network ${r.net}` : ""}, anomalous or not. Click a row to open it.`}>
          <VirtualTable columns={columns} fetchPage={fetchPage} queryKey={queryKey} sort={sort} onSort={setSort} height={Math.min(420, 30 * (r.sessions.total + 1) + 2 + 16)} freeze={2}
            selectedKey={selected} onRowClick={(x) => setSelected(x.session_id)} label="Sessions of the search" />
        </Card>

        {(own.length > 1 || ctx.length > 0) && <Card title={r.net ? <>Network context: <span class="wp-mono">{r.net}</span></> : `Entities (${fmtNum(r.entities.length)})`}
          sub={r.net ? "The address itself, other addresses in the same network, and network entities that cover it." : "The entities this search matched."}>
          <VirtualTable rows={r.entities} rowKey={(e) => e.entity} height={Math.min(300, 30 * (r.entities.length + 1) + 2 + 16)} label="Entities"
            onRowClick={(e) => investigate(investigateQuery(e.entity))} selectedKey={null} columns={[
              { key: "entity", label: "Entity", width: 200, grow: true, render: (e) => <span class="wp-mono">{e.entity}</span> },
              { key: "kind", label: "Kind", width: 64, render: (e) => e.kind, title: (e) => KIND_LABEL[e.kind] || e.kind },
              { key: "scope", label: "Scope", width: 112, render: (e) => SCOPE_TEXT[e.scope] || e.scope },
              { key: "sessions", label: "Sessions", width: 74, num: true, render: (e) => fmtNum(e.sessions) },
              { key: "anomalies", label: "Anomalies", width: 84, num: true, render: (e) => fmtNum(e.anomalies) },
              { key: "max_risk", label: "Max risk", width: 84, num: true, render: (e) => <Risk score={e.max_risk} /> },
              { key: "graph", label: "Graph", width: 72, render: (e) => <button class="wp-btn sm" type="button" tabIndex={-1} onClick={(ev) => { ev.stopPropagation(); showGraph({ scope: "entity", entity: e.entity }); }}>Graph</button>, title: () => "Show in graph" }]} />
          <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }}>Click a row to investigate that entity.</p>
        </Card>}

        {chains.map((c) => (
          <Card key={c.id} title={<>Kill chain of campaign <span class="wp-mono">{c.id}</span>{c.full_chain ? <span class="wp-tag full" data-testid="inv-full-chain">{fullChainLabel(c.kill_chain)}</span> : null}</>}
            actions={<button class="wp-btn sm" type="button" onClick={() => openCampaign(c.id)}>Open campaign</button>}
            sub={`${plural(c.sessions, "session")} of this search belong to it${c.status ? ` (${c.status})` : ""}.`}>
            <KillChain campaign={c} />
          </Card>))}

        {r.neighbours.length > 0 && <Card title="Similar sessions of other entities" sub="The nearest baseline sessions of other entities to this search's sessions (cosine similarity).">
          {r.neighbours.map((n) => <div class="wp-nb" key={n.session_id}>
            <span class="wp-scorebar" style={{ width: `${Math.max(2, (n.score || 0) * 60)}px` }} />
            <span class="score">{fmtScore(n.score)}</span>{" "}
            <span class="wp-mono wp-small">{n.entity}</span><InvestigateButton entity={n.entity} onInvestigate={(e) => investigate(investigateQuery(e))} />
            <span class="wp-small wp-muted"> {n.session_id} (to {n.from})</span>
          </div>)}
        </Card>}
      </div>
      <SessionCard detail={detail} loading={loading} env={env} toast={toast} api={api}
        onOpen={(sid) => setSelected(sid)} onCampaign={openCampaign} onGraph={(e) => showGraph({ scope: "entity", entity: e })}
        onInvestigate={detail && investigateQuery(detail.entity) === investigateQuery(query) ? null : (e) => investigate(investigateQuery(e))} />
    </div>
  );
}
