// Anomalies (DESIGN.md 13.2): a virtual table paged from the run (sort and filter on columns in
// the engine or the report model) and the sticky session panel.
import { useContext, useEffect, useMemo, useState, useCallback } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Seg, TypeChips, Verdict, Risk, EntityCell, useAsync } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { SessionCard } from "../components/SessionPanel.jsx";
import { fmtScore, fmtTime, fmtNum } from "../format.js";
import { TYPES, VERDICTS, VERDICT_LABEL, KIND_LABEL, CISA_FILTERS, sigLabel, patternLabel, EXEC_LABEL, TIER_LABEL, AI_LABEL, AI_SHORT,
  ATTACK_BASIS_LABEL, OUTCOME_LABEL, attackTitle } from "../labels.js";
import { CisaBadge, cisaTitle } from "../components/CisaBadge.jsx";
import { download, exportName } from "../download.js";
import { investigateQuery } from "../model/lookup.js";
import { AllowlistBadge, AllowlistToggle, AllowlistBanners, AL_BADGE_W } from "../components/Allowlist.jsx";

// Identity first (risk, entity, verdict, what), then the context columns; Risk and Entity stay in
// view when the table scrolls sideways, and What takes the width the card has left.
export const anomalyTable = (onInvestigate, withCisa = true, listed = false) => [
  { key: "risk", label: "Risk", width: 80, num: true, render: (r) => <Risk score={r.risk} /> },
  { key: "entity", label: "Entity", width: 200, render: (r) => <EntityCell entity={r.entity} onInvestigate={onInvestigate} /> },
  { key: "verdict", label: "Verdict", width: 132 + (listed ? AL_BADGE_W : 0), render: (r) => <span>{<Verdict verdict={r.verdict} />}{r.allowlist && <AllowlistBadge mark={r.allowlist} />}</span>,
    title: (r) => `${VERDICT_LABEL[r.verdict] || r.verdict || ""}${r.allowlist ? ` \u00b7 ${r.allowlist === "conflict" ? "Allow-listed, conflict (shown)" : "Allow-listed"}` : ""}` },
  { key: "attack", label: "Attack", width: 132, render: (r) => <AttackCell a={r.attack} />, title: (r) => attackTitle(r.attack) },
  { key: "exec", label: "Execution", width: 132, render: (r) => (r.exec ? <span>{r.exec}</span> : <span class="wp-muted">{"\u2013"}</span>),
    title: (r) => `${r.exec ? `${r.exec}. ` : ""}How the session was run (per session). Descriptive only: never changes the risk or the verdict.` },
  { key: "ai", label: "AI", width: 104, render: (r) => (r.ai ? <span class={r.ai === "confirmed" ? "wp-ai-tag" : r.ai === "unconfirmed" ? "wp-muted" : ""}>{AI_SHORT[r.ai] || r.ai}</span> : <span class="wp-muted">{"\u2013"}</span>),
    title: (r) => (r.ai ? `${AI_LABEL[r.ai] || r.ai}. Only host telemetry records AI tooling; user agents and payload wording are client claims.` : "not classified in this report") },
  { key: "cisa", label: "CISA", width: 104, render: (r) => (r.cisa ? <CisaBadge c={r.cisa} compact /> : ""), title: (r) => (r.cisa ? cisaTitle(r.cisa) : "no CISA rule indicator") },
  { key: "display", label: "What", width: 220, grow: true, sortable: false, render: (r) => <span>{r.display}</span> },
  { key: "types", label: "Types", width: 96, render: (r) => <TypeChips types={r.types} />, title: (r) => (r.types || []).join(", ") || "normal" },
  { key: "pattern", label: "Top pattern", width: 170, render: (r) => (r.pattern ? patternLabel(r.pattern) : <span class="wp-muted">{"\u2013"}</span>) },
  { key: "campaign", label: "Campaign", width: 84, render: (r) => r.campaign || "" },
  { key: "start", label: "Start (UTC)", width: 150, render: (r) => fmtTime(r.start) },
  { key: "requests", label: "Requests", width: 80, num: true, render: (r) => fmtNum(r.requests) },
  { key: "nn_score", label: "NN sim.", width: 70, num: true, render: (r) => fmtScore(r.nn_score) },
  { key: "cluster", label: "Cluster", width: 64, sortable: false, render: (r) => r.cluster || "" },
].filter((c) => withCisa || c.key !== "cisa");

/** The attack-axis cell: tier, a basis mark (A: the triage verdict, S: session signals) and the outcome */
export function AttackCell({ a }) {
  if (!a) return <span class="wp-muted">{"\u2013"}</span>;
  return (
    <span class="wp-attack">
      <span class={`wp-tier ${a.tier}`}>{(TIER_LABEL[a.tier] || a.tier).toLowerCase()}</span>
      {a.basis && <abbr class="wp-basis" title={ATTACK_BASIS_LABEL[a.basis] || a.basis} aria-label={ATTACK_BASIS_LABEL[a.basis] || a.basis}>{a.basis === "analyst" ? "A" : "S"}</abbr>}
      {a.outcome && <span class="wp-muted"> {"\u00b7"} {a.outcome}</span>}
    </span>
  );
}

const EXEC_FILTERS = ["adaptive", "scripted", "interactive", "mixed", "unknown", "ai_suspected", "ai_confirmed"];

export function AnomaliesView() {
  const { api, env, run, focus, setFocus, toast, setTab, openCampaign, showGraph, investigate, alGen = 0, showAl = false } = useContext(Ctx);
  const alInfo = run?.allowlist || null;
  const onInvestigate = useCallback((e) => investigate(investigateQuery(e)), [investigate]);
  const withCisa = !!run?.cisa?.hits?.sessions;
  const listed = !!alInfo;
  const columns = useMemo(() => anomalyTable(onInvestigate, withCisa, listed), [onInvestigate, withCisa, listed]);
  const init = focus.filter || {};
  const [scope, setScope] = useState(init.scope || "anomalies");
  const [exec, setExec] = useState(init.exec || "");
  const [tier, setTier] = useState(init.tier || "");
  // the Overview's reaction-pattern line: the sessions whose reaction-to-failures family fired
  const [react, setReact] = useState(init.react || "");
  const [type, setType] = useState(init.type || "");
  const [verdict, setVerdict] = useState(init.verdict || "");
  const [kind, setKind] = useState("");
  const [pattern, setPattern] = useState(focus.pattern || "");
  const [campaign, setCampaign] = useState(init.campaign || "");
  const [cisa, setCisa] = useState(init.cisa || "");
  const [text, setText] = useState(init.text || "");
  const [sort, setSort] = useState({ key: "risk", dir: "desc" });
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const selected = focus.session;

  useEffect(() => { if (focus.filter || focus.pattern) setFocus((f) => ({ ...f, filter: null, pattern: null })); }, []);
  const facets = useAsync(() => (run && api.can("facets") ? api.q("facets", alInfo ? { allowlisted: showAl ? "show" : "hide" } : {}) : null), [run?.runId, alGen, showAl]);

  useEffect(() => {
    if (!selected || !run) { setDetail(null); return undefined; }
    let alive = true;
    setLoading(true);
    api.q("session", { sessionId: selected })
      .then((d) => alive && setDetail(d), (e) => { if (alive) { setDetail(null); toast(e.message, "error"); } })
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [selected, run?.runId]);

  const filter = useMemo(() => ({ scope, type: type || null, verdict: verdict || null, kind: kind || null, pattern: pattern || null,
    campaign: campaign || null, cisa: cisa || null, exec: exec || null, tier: tier || null, text: text.trim() || null,
    ...(react ? { react } : {}), ...(alInfo ? { allowlisted: showAl ? "show" : "hide" } : {}) }),
  [scope, type, verdict, kind, pattern, campaign, cisa, exec, tier, text, react, !!alInfo, showAl]);
  const queryKey = `${run?.runId}|${JSON.stringify(filter)}|${sort.key}:${sort.dir}|al${alGen}`;
  const fetchPage = useCallback((offset, limit) => api.q("anomalies", { sort, filter, offset, limit }), [queryKey]);
  const [total, setTotal] = useState(null);
  const [includeContext, setIncludeContext] = useState(false);
  useEffect(() => { if (run) api.q("anomalies", { sort, filter, offset: 0, limit: 0 }).then((r) => setTotal(r.total), () => setTotal(null)); }, [queryKey]);

  if (!run) return <NoRun setTab={setTab} what="The anomalies table" />;

  const exportRun = async (format) => {
    try {
      // json and jsonl come back as a Blob streamed in the worker (never one string of the report)
      const r = await api.q("exportRun", { format, includeContext, as: format === "csv" ? "text" : "blob" });
      download(exportName(r.name, run?.sampling), r.blob ?? r.text ?? new Uint8Array(r.data), r.mime);
    } catch (e) { toast(e.message, "error"); }
  };
  const f = facets.data || {};
  const opt = (list, label) => (list || []).map(([v, n]) => <option key={v} value={v}>{label(v)} ({fmtNum(n)})</option>);
  return (
    <div class="wp-grid split">
      <Card title={`${scope === "anomalies" ? "Anomalies" : "Sessions"} (${fmtNum(total)})`}
        sub="Sorted by heuristic risk by default; click a column to sort. The verdict is the browser's first-pass triage from the session's signals and patterns."
        actions={<>
          <button class="wp-btn sm" type="button" onClick={() => exportRun("csv")}>Export CSV</button>
          <button class="wp-btn sm" type="button" onClick={() => exportRun("json")}>Export JSON</button>
          <button class="wp-btn sm" type="button" onClick={() => exportRun("jsonl")}>Results JSONL</button>
          {run.hasContext && <label class="wp-small" title="Context reflects the exporter's ES access; off by default"><input type="checkbox" checked={includeContext} onChange={(e) => setIncludeContext(e.target.checked)} data-testid="export-ctx" /> Include ES context</label>}
        </>}>
        {alInfo && <AllowlistBanners info={alInfo} what="anomalies" hidden={alInfo.suppressed.anomalies} onInvestigate={investigate} />}
        <div class="wp-row" style={{ marginBottom: "10px" }}>
          {alInfo && <AllowlistToggle n={alInfo.suppressed.anomalies} />}
          <Seg value={scope} label="Scope" options={[["anomalies", "Anomalies"], ["all", "All sessions"]]} onChange={setScope} />
          <select class="wp-input" aria-label="Type" value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">Any type</option>{f.types ? opt(f.types, (v) => v) : TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <select class="wp-input" aria-label="Verdict" value={verdict} onChange={(e) => setVerdict(e.target.value)}>
            <option value="">Any verdict</option>{f.verdicts ? opt(f.verdicts, (v) => VERDICT_LABEL[v] || v) : VERDICTS.map((v) => <option key={v} value={v}>{VERDICT_LABEL[v]}</option>)}
          </select>
          <select class="wp-input" aria-label="Entity kind" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">Any entity kind</option>{opt(f.kinds, (v) => KIND_LABEL[v] || v)}
          </select>
          <select class="wp-input" aria-label="Pattern" value={pattern} onChange={(e) => setPattern(e.target.value)}>
            <option value="">Any pattern</option>{opt(f.patterns, patternLabel)}
          </select>
          <select class="wp-input" aria-label="Campaign" value={campaign} onChange={(e) => setCampaign(e.target.value)}>
            <option value="">Any campaign</option>{opt(f.campaigns, (v) => v)}
          </select>
          {(f.cisa?.length > 0 || cisa) && <select class="wp-input" aria-label="CISA IOC" data-testid="anom-cisa" value={cisa} onChange={(e) => setCisa(e.target.value)}>
            <option value="">Any CISA status</option>{CISA_FILTERS.map(([v, l]) => {
              const n = v === "any" ? (f.cisa || []).reduce((a, [, c]) => a + c, 0) : (f.cisa || []).find(([k]) => k === v)?.[1];
              return <option key={v} value={v}>{v === "any" ? "CISA IOC: any" : `CISA IOC: ${l.toLowerCase()}`}{n !== undefined ? ` (${fmtNum(n)})` : ""}</option>;
            })}
          </select>}
          {(f.tiers?.length > 0 || tier) && <select class="wp-input" aria-label="Attack tier" data-testid="anom-tier" value={tier} onChange={(e) => setTier(e.target.value)}>
            <option value="">Any attack tier</option>
            <option value="ge_medium">Attack: medium or high</option>
            {["high", "medium", "low", "none"].map((v) => { const n = (f.tiers || []).find(([k]) => k === v)?.[1]; return <option key={v} value={v}>Attack: {TIER_LABEL[v].toLowerCase()}{n !== undefined ? ` (${fmtNum(n)})` : ""}</option>; })}
          </select>}
          {(f.exec?.length > 0 || exec) && <select class="wp-input" aria-label="Execution" data-testid="anom-exec" value={exec} onChange={(e) => setExec(e.target.value)}>
            <option value="">Any execution</option>
            {EXEC_FILTERS.map((v) => { const n = (f.exec || []).find(([k]) => k === v)?.[1]; return <option key={v} value={v}>{v === "unknown" ? "Unknown only" : EXEC_LABEL[v]}{n !== undefined ? ` (${fmtNum(n)})` : ""}</option>; })}
          </select>}
          {react && <span class="wp-tag own wp-chip" data-testid="anom-react-chip">reaction pattern: {react.replace("_", " ")} <button class="wp-iconbtn x" type="button" aria-label="Clear the reaction-pattern filter" onClick={() => setReact("")}>{"\u2715"}</button></span>}
          <input class="wp-input" type="search" placeholder="Filter entity, session, signal" value={text} onInput={(e) => setText(e.target.value)} style={{ flex: "1 1 160px" }} aria-label="Filter text" />
        </div>
        <VirtualTable columns={columns} fetchPage={fetchPage} queryKey={queryKey} sort={sort} onSort={setSort} height={620} freeze={2}
          selectedKey={selected} onRowClick={(r) => setFocus((x) => ({ ...x, session: r.session_id }))} label="Anomalies"
          refreshKey={alGen} rowClass={(r) => (r.allowlist === "suppressed" ? "wp-al-dim" : "")} />
        {f.signals?.length > 0 && <p class="wp-small wp-muted" style={{ marginTop: "8px" }}>
          Most common signals: {f.signals.slice(0, 8).map(([k, n]) => `${sigLabel(k)} (${n})`).join(", ")}.</p>}
        <p class="wp-small wp-muted">Thresholds of this run: OUTLIER &lt; {run.thresholds?.outlier ?? "\u2013"}, CLUSTER {"\u2265"} {run.thresholds?.cluster ?? "\u2013"}.</p>
      </Card>
      <SessionCard detail={detail} loading={loading} env={env} toast={toast} api={api}
        onOpen={(sid) => setFocus((x) => ({ ...x, session: sid }))} onCampaign={openCampaign} onGraph={(e) => showGraph({ scope: "entity", entity: e })} onInvestigate={onInvestigate} />
    </div>
  );
}
