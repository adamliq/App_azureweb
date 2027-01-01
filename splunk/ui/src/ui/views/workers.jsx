// Workers (design 0.1.7 section 14): the ARTEX worker IDs of the run (id, score, confidence with
// its reasons, addresses, hosts, sources, first and last seen, requests, campaign), the decoded
// loot names (host and path, user profiles as <user>), the self-naming tokens (class, literals,
// sources, addresses, authorised mark) and the generic odd prefixes (low confidence), filtered
// by campaign or address, with Investigate pivots and "KQL for these workers". Marks are leads,
// never attribution; absence is not evidence. The selected ID and the filters live in page
// memory only (never in storage or the URL).
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Empty, ErrorNote, useAsync } from "../components/basic.jsx";
import { fmtNum } from "../format.js";
import { ARTEX_NOTE, ARTEX_CISA_NOTE, ARTEX_SOURCES, WORKERS_EMPTY, WORKER_REASON, WORKER_EVIDENCE, WORKER_MISSING, NAME_BECAUSE, MARK_SOURCE_STATE, SMB_GAP, markSourceLabel } from "../labels.js";
import { ConfChip, workerWhy, spanText, sourcesText } from "../components/Marks.jsx";
import { KqlExport } from "../components/KqlExport.jsx";
import { strictIp } from "../model/timeline.js";

const list = (xs, n = 8) => { const a = (xs || []).slice(0, n); return a.join(", ") + ((xs || []).length > n ? ` +${(xs || []).length - n}` : ""); };

/** The sources line: each kind in the run or not, plus the gaps (pure; tested) */
export function workerSources(v) {
  const s = v?.sources || {};
  const out = [];
  const web = s.web && typeof s.web === "object" ? s.web : {};
  for (const [k, n] of Object.entries(web)) out.push({ kind: `web:${k}`, text: `${markSourceLabel(`web:${k}`)}: ${fmtNum(n)} requests`, inRun: n > 0 });
  for (const [k, st] of Object.entries(s)) {
    if (k === "web") continue;
    out.push({ kind: k, text: `${markSourceLabel(k)}: ${MARK_SOURCE_STATE[st] || st}${st !== "in_run" && (k === "aks_audit" || k === "dns") ? " (marks-only source; Settings turns it on in the Splunk app)" : ""}`, inRun: st === "in_run" });
  }
  if ((v?.gaps || []).includes("smb")) out.push({ kind: "smb", text: SMB_GAP, inRun: false });
  return out;
}

function WorkerTable({ rows, sel, setSel, investigate, authorized = false }) {
  return (
    <div class="wp-table-wrap" style={{ maxHeight: "420px" }}>
      <table class="wp-table" aria-label={authorized ? "Worker IDs of authorised testers" : "Worker IDs"} data-testid={authorized ? "workers-auth-table" : "workers-table"}>
        <thead><tr><th>ID</th><th class="num">Score</th><th>Confidence</th><th>Addresses</th><th>Hosts</th><th>Sources</th><th>First and last seen (UTC)</th><th class="num">Requests</th><th>Campaign</th><th>Pivot</th></tr></thead>
        <tbody>{rows.map((w) => (
          <tr key={w.id} class={`clickable${sel === w.id ? " selected" : ""}`} tabIndex={0} aria-selected={sel === w.id ? "true" : "false"}
            onClick={() => setSel(sel === w.id ? null : w.id)} onKeyDown={(e) => { if (e.target !== e.currentTarget) return; if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSel(sel === w.id ? null : w.id); } }}>
            <td class="wp-mono">{w.id}{w.task ? <span class="wp-small wp-muted"> (task {w.task})</span> : ""}</td>
            <td class="num">{fmtNum(w.score)}</td>
            <td title={workerWhy(w)}><ConfChip conf={w.conf} /><div class="wp-small wp-muted">{(w.evidence || []).map((k) => WORKER_EVIDENCE[k] || WORKER_REASON[k] || k).join(", ") || (w.reasons || []).map((k) => WORKER_REASON[k] || k).join(", ")}</div></td>
            <td class="wp-mono wp-small">{list(w.ips, 4)}</td>
            <td class="wp-small wp-wrap">{list(w.hosts, 4)}</td>
            <td class="wp-small">{sourcesText(w.sources)}</td>
            <td class="wp-small">{spanText(w)}</td>
            <td class="num">{fmtNum(w.requests)}</td>
            <td class="wp-mono wp-small">{list(w.campaigns, 2) || "\u2013"}</td>
            <td><button class="wp-btn sm" type="button" data-testid="workers-pivot" onKeyDown={(e) => e.stopPropagation()} onClick={(e) => { e.stopPropagation(); investigate(`worker:${w.id}`); }}>Investigate</button></td>
          </tr>))}</tbody>
      </table>
    </div>
  );
}

function WorkerDetail({ w, investigate }) {
  if (!w) return null;
  return (
    <div class="wp-mark-detail" data-testid="workers-detail">
      <h3>Worker <span class="wp-mono">{w.id}</span></h3>
      <dl class="wp-kv">
        <dt>Why</dt><dd>{workerWhy(w)}</dd>
        {(w.missing || []).length > 0 && <><dt>Not judged</dt><dd>{w.missing.map((m) => WORKER_MISSING[m] || m).join(", ")}</dd></>}
        <dt>Addresses</dt><dd>{(w.ips || []).map((ip, i) => <span key={ip}>{i ? ", " : ""}<button class="wp-link wp-mono" type="button" onClick={() => investigate(ip)} title="Everything this address did in the run">{ip}</button></span>)}</dd>
        <dt>Hosts</dt><dd>{list(w.hosts, 8) || "\u2013"}</dd>
        <dt>Sources</dt><dd>{sourcesText(w.sources)}</dd>
        {(w.loot || []).length > 0 && <><dt>Loot names</dt><dd>{w.loot.map((l, i) => <div key={i} class="wp-mono wp-small">{l.host} {"\u00b7"} {l.path}</div>)}</dd></>}
        <dt>Wording</dt><dd class="wp-muted">{w.wording}</dd>
      </dl>
    </div>
  );
}

function NameTable({ rows, investigate, authorized = false }) {
  return (
    <div class="wp-table-wrap" style={{ maxHeight: "360px" }}>
      <table class="wp-table" aria-label={authorized ? "Self-naming tokens of authorised testers" : "Self-naming tokens"} data-testid={authorized ? "names-auth-table" : "names-table"}>
        <thead><tr><th>Class</th><th>Literals</th><th class="num">Hits</th><th>Confidence</th><th>Sources</th><th>Addresses</th><th>First and last seen (UTC)</th><th>Authorised</th><th>Pivot</th></tr></thead>
        <tbody>{rows.map((t) => (
          <tr key={`${t.class}|${(t.ips || []).join(",")}`}>
            <td class="wp-mono">{t.class}</td>
            <td class="wp-mono wp-small wp-wrap">{list(t.literals, 4)}</td>
            <td class="num">{fmtNum(t.count)}</td>
            <td><ConfChip conf={t.conf} />{(t.because || []).length > 0 && <div class="wp-small wp-muted">{t.because.map((b) => NAME_BECAUSE[b] || b).join(", ")}</div>}</td>
            <td class="wp-small">{sourcesText(t.sources)}</td>
            <td class="wp-mono wp-small">{list(t.ips, 4)}</td>
            <td class="wp-small">{spanText(t)}</td>
            <td class="wp-small">{t.authorized ? <span class="wp-tag" data-testid="names-authorized">authorised tester</span> : "\u2013"}{t.note ? <div class="wp-muted">{t.note}</div> : ""}</td>
            <td><button class="wp-btn sm" type="button" data-testid="names-pivot" onClick={() => investigate(`name:${t.class}`)}>Investigate</button></td>
          </tr>))}</tbody>
      </table>
    </div>
  );
}

export function WorkersView() {
  const { api, run, setTab, focus, setFocus, investigate } = useContext(Ctx);
  const [campaign, setCampaign] = useState(null);
  const [ip, setIp] = useState(null);
  const [ipText, setIpText] = useState("");
  const [ipErr, setIpErr] = useState("");
  const [sel, setSel] = useState(null);
  // another view's "Open in Workers" ({campaign} or {ip}): applied once, then cleared
  const fw = focus?.workers;
  useEffect(() => {
    if (!fw) return;
    setCampaign(fw.campaign || null);
    const a = fw.ip ? strictIp(String(fw.ip)) : null;
    setIp(a); setIpText(a || ""); setSel(null);
    setFocus((f) => ({ ...f, workers: null }));
  }, [fw?.at]);
  const can = !!run && api.can("artex");
  const q = useAsync(() => (can ? api.q("artex", { campaign, ip }) : null), [run?.runId, can, campaign, ip]);
  const v = q.data;
  const srcs = useMemo(() => (v?.available ? workerSources(v) : []), [v]);
  if (!run) return <NoRun setTab={setTab} what="The Workers view" />;
  if (!can) return <Empty title="Workers are not available">This run cannot answer the Workers view.</Empty>;
  if (q.error) return <ErrorNote error={q.error} />;
  if (!v) return <div class="wp-muted">Loading{"\u2026"}</div>;
  if (!v.available) return <Empty title="No ARTEX marks in this report">This report predates worker-ID and self-naming detection (webprint 0.1.7); re-run the analysis to see them.</Empty>;
  const applyIp = () => {
    const t = ipText.trim();
    if (!t) { setIp(null); setIpErr(""); return; }
    const a = strictIp(t);
    if (!a) { setIpErr("Not a valid IP address."); return; }
    setIpErr(""); setIp(a); setSel(null);
  };
  const selW = sel ? [...v.workers, ...v.authorizedWorkers].find((w) => w.id === sel) || null : null;
  const none = !v.workers.length && !v.names.length && !v.generic.length && !v.authorizedWorkers.length && !v.authorizedNames.length;
  const filtered = !!(campaign || ip);
  return (
    <div class="wp-grid" data-testid="workers-view">
      <Card title="ARTEX marks" sub={ARTEX_NOTE}
        actions={<KqlExport what="workers" label="KQL for these workers" compact testid="workers-kql" filter={{ campaign, ip }} />}>
        <div class="wp-row" style={{ marginBottom: "8px" }}>
          <label class="wp-field">Campaign<select class="wp-input" data-testid="workers-campaign" value={campaign || ""} onChange={(e) => { setCampaign(e.currentTarget.value || null); setSel(null); }}>
            <option value="">All campaigns</option>{v.campaigns.map((c) => <option key={c.id} value={c.id}>{c.id} ({fmtNum(c.workers)} workers, {fmtNum(c.names)} names)</option>)}
            {campaign && !v.campaigns.some((c) => c.id === campaign) && <option value={campaign}>{campaign}</option>}</select></label>
          <form class="wp-row" style={{ gap: "6px", alignItems: "flex-end" }} onSubmit={(e) => { e.preventDefault(); applyIp(); }}>
            <label class="wp-field">Address<input class="wp-input" type="search" value={ipText} data-testid="workers-ip" aria-invalid={ipErr ? "true" : "false"}
              aria-describedby={ipErr ? "workers-ip-err" : undefined} onInput={(e) => setIpText(e.currentTarget.value)} placeholder="an IP address" spellcheck={false} autocomplete="off" /></label>
            <button class="wp-btn sm" type="submit">Filter</button>
            {filtered && <button class="wp-btn sm" type="button" data-testid="workers-clear" onClick={() => { setCampaign(null); setIp(null); setIpText(""); setIpErr(""); setSel(null); }}>Clear filters</button>}
          </form>
        </div>
        {ipErr && <div class="wp-small wp-warntext" role="alert" id="workers-ip-err">{ipErr}</div>}
        <p class="wp-small" style={{ margin: "0 0 6px" }} data-testid="workers-counts">{fmtNum(v.counts.workers)} worker {v.counts.workers === 1 ? "ID" : "IDs"} ({fmtNum(v.counts.strong)} strong leads, {fmtNum(v.counts.lead)} leads), {fmtNum(v.counts.names)} name {v.counts.names === 1 ? "class" : "classes"}, {fmtNum(v.counts.generic)} generic {v.counts.generic === 1 ? "prefix" : "prefixes"}{filtered ? " in this filter" : ""}.
          {v.suppressed?.not_attack_like ? ` ${fmtNum(v.suppressed.not_attack_like)} ID sightings on requests that were not attack-like are not counted.` : ""}
          {v.suppressed?.app_namespace ? ` ${fmtNum(v.suppressed.app_namespace)} IDs look like an application's own namespace and are not shown.` : ""}
          {v.suppressed?.relation_only ? ` ${fmtNum(v.suppressed.relation_only)} IDs had only nearby IDs and a short lifetime (no task path, keyword, loot name or second host) and are not shown.` : ""}
          {v.suppressed?.back_tier ? ` ${fmtNum(v.suppressed.back_tier)} sightings on back-tier rows a logged front tier forwarded are counted once, in the front tier's row.` : ""}</p>
        <ul class="wp-small wp-muted" style={{ margin: "0 0 0 18px", padding: 0 }}>{(v.caveats || []).map((c) => <li key={c}>{c}</li>)}<li>{ARTEX_CISA_NOTE}</li></ul>
      </Card>
      {none ? <Card title="Worker IDs"><div data-testid="workers-empty"><p style={{ margin: 0 }}>{WORKERS_EMPTY}{filtered ? " (in this filter)" : ""}</p>
        <p class="wp-small wp-muted">Absence is not evidence: an agent can leave no ID or name in the fields these logs carry.</p>
        <ul class="wp-small" style={{ margin: "0 0 0 18px", padding: 0 }}>{srcs.filter((s) => !s.inRun).map((s) => <li key={s.kind}>{s.text}</li>)}</ul></div></Card> : <>
        <Card title={`Worker IDs (${fmtNum(v.workers.length)})`} sub="Tokens i followed by 2 to 7 digits from names and paths (never random ids), scored: a full task path 3, an ARTEX keyword nearby 2, a decoded loot name 2, another ID nearby 1, more than one host or source 1, a short lifetime 1; shown from 2 with a task path, keyword, loot name or second host. Strong needs two of: more than one host within minutes, concurrent IDs, a full task path, an ARTEX keyword. Select a row for its details.">
          {v.workers.length ? <WorkerTable rows={v.workers} sel={sel} setSel={setSel} investigate={investigate} /> : <p class="wp-small wp-muted" data-testid="workers-none">{WORKERS_EMPTY}</p>}
          <WorkerDetail w={selW} investigate={investigate} />
          {v.layout.length > 0 && <ul class="wp-small" data-testid="workers-layout" style={{ margin: "8px 0 0 18px", padding: 0 }}>{v.layout.map((l, i) => <li key={i}>{l.text}</li>)}</ul>}
        </Card>
        {v.loot.length > 0 && <Card title={`Loot names (${fmtNum(v.loot.length)})`} sub="File names of the form i<id>_<host>__<path>, decoded: the worker, the host it came from and the original path, with user profile folders shown as <user>.">
          <div class="wp-table-wrap"><table class="wp-table" aria-label="Loot names" data-testid="loot-table"><thead><tr><th>Worker</th><th>Host</th><th>Decoded path</th><th class="num">Seen</th></tr></thead>
            <tbody>{v.loot.map((l, i) => <tr key={i}><td class="wp-mono">{l.id}</td><td class="wp-mono">{l.host}</td><td class="wp-mono wp-wrap">{l.path}</td><td class="num">{fmtNum(l.n)}</td></tr>)}</tbody></table></div>
        </Card>}
        <Card title={`Self-naming tokens (${fmtNum(v.names.length)})`} sub={v.nameCaveat || "client-written; not attribution evidence; absence is not evidence"}>
          {v.names.length ? <NameTable rows={v.names} investigate={investigate} /> : <p class="wp-small wp-muted">No self-naming token{filtered ? " in this filter" : ""}.</p>}
          {v.authorizedNames.length + v.authorizedWorkers.length > 0 && <div data-testid="workers-authorized" style={{ marginTop: "10px" }}>
            <h3>Authorised testing</h3>
            <p class="wp-small wp-muted" style={{ margin: "0 0 6px" }}>These match an authorised tester entry (cisa_authorized or the IP allow-list): check that they are your own test. They are not counted above and never enter the KQL lists.</p>
            {v.authorizedWorkers.length > 0 && <WorkerTable rows={v.authorizedWorkers} sel={sel} setSel={setSel} investigate={investigate} authorized />}
            {v.authorizedNames.length > 0 && <NameTable rows={v.authorizedNames} investigate={investigate} authorized />}
          </div>}
          {v.benign.length > 0 && <details class="wp-small wp-muted" data-testid="workers-benign" style={{ marginTop: "8px" }}><summary>Benign context: {fmtNum(v.benign.length)} pentest-like {v.benign.length === 1 ? "token" : "tokens"}</summary>
            <p style={{ margin: "4px 0 0" }}>On addresses with no attack-like request (could be your own team): {v.benign.map((t) => t.class).join(", ")}.</p></details>}
        </Card>
        {v.generic.length > 0 && <Card title={`Generic prefixes (${fmtNum(v.generic.length)}, low confidence)`} sub="The same unusual prefix in several source kinds, one of them a SQL identifier in a web request: a generic pattern, lower confidence.">
          <div class="wp-table-wrap"><table class="wp-table" aria-label="Generic prefixes" data-testid="generic-table"><thead><tr><th>Prefix</th><th>Examples</th><th>Source kinds</th><th>Addresses</th><th>Confidence</th></tr></thead>
            <tbody>{v.generic.map((g) => <tr key={g.prefix}><td class="wp-mono">{g.prefix}</td><td class="wp-mono wp-small">{list(g.examples, 4)}</td><td class="wp-small">{sourcesText(g.kinds)}</td>
              <td class="wp-mono wp-small">{list(g.ips, 4)}</td><td><ConfChip conf={g.conf} /></td></tr>)}</tbody></table></div>
        </Card>}
      </>}
      <Card title="Sources read for marks" sub="Where worker IDs and name tokens were looked for in this run.">
        <ul class="wp-small" data-testid="workers-sources" style={{ margin: "0 0 0 18px", padding: 0 }}>{srcs.map((s) => <li key={s.kind} class={s.inRun ? "" : "wp-muted"}>{s.text}</li>)}</ul>
        <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }}>{ARTEX_SOURCES}</p>
      </Card>
    </div>
  );
}
