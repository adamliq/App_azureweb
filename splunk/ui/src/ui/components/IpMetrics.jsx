// The Investigate view's Metrics card (splunk/DESIGN.md 23.10): the address's Threat IPs row
// (report.ips) as a key-value grid, its Azure resources with portal links; for a range, a compact
// table of the listed addresses in it. When the address has no row it says why.
import { useContext } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Verdict, Risk, MixBar, useAsync } from "./basic.jsx";
import { fmtNum, fmtTime, fmtDur, fmtBytes, fmtPct, DASH } from "../format.js";
import { patternLabel, stageLabel, BASELINE_LABEL, BASELINE_NOTE, AGGR_LABEL, AGGR_NOTE, RES_TYPE_LABEL, fullChainLabel, EXEC_LABEL, AI_LABEL, IP_EXEC_NOTE, ACCOUNTS_NOTE, accountsText } from "../labels.js";
import { themeVars } from "../charts.jsx";
import { PortalLink, capText, ttbText, typesText, hostsText } from "../views/ips.jsx";
import { CisaBadge, cisaCatsText, cisaTitle, cisaIdsText, cisaSourcesText } from "./CisaBadge.jsx";

/** The "CISA ARTEX" line of an address (11.7): its row's cisa, or "none" / "not evaluated". */
export function CisaLine({ c, data }) {
  if (!c) return <span class="wp-muted">{data?.cisa ? "no rule indicator" : "not evaluated in this run"}</span>;
  const ids = c.ids || [];
  return (
    <span data-testid="ip-metrics-cisa">
      <CisaBadge c={c} showStrength />{" "}
      <span class="wp-small">{fmtNum(c.requests)} requests {"\u00b7"} {cisaCatsText(c) || DASH}</span>
      <div class="wp-small wp-muted wp-mono" title={cisaTitle(c)}>{cisaIdsText(ids)}{c.ids_more ? ` +${fmtNum(c.ids_more)} more` : ""}{c.first ? <span style={{ fontFamily: "inherit" }}> {"\u00b7"} {fmtTime(c.first)} {"\u2192"} {fmtTime(c.last)}</span> : null}</div>
    </span>
  );
}

/** The single address of an ip search (the /32 or /128 cidr), or null. */
export function addressOf(r) {
  const c = r?.cidrs?.length === 1 ? r.cidrs[0] : null;
  if (!c || !(c.endsWith("/32") || c.endsWith("/128"))) return null;
  return c.slice(0, c.lastIndexOf("/"));
}

/** The reason text when an address has no row. */
export function noRowText(res) {
  if (!res || res.reason === "no_ips") return "This report predates Threat IPs; re-run the analysis to see per-IP metrics.";
  if (res.reason === "not_listed") {
    return `Counted but not listed: only anomalous IPs and the top ${fmtNum(res.caps?.top ?? 500)} by requests are kept (${fmtNum(res.other?.ips)} others are summed).`;
  }
  return res.thin
    ? "No session of this address in the run. An address whose sessions all had fewer than 3 requests is counted in the totals but has no row."
    : "No requests from this address in the run.";
}

const list = (xs, render = (x) => x) => (xs?.length ? xs.map(render).join(", ") : null);
const none = <span class="wp-muted">none</span>;

function Row({ row, data, onCampaign }) {
  const t = themeVars();
  const st = row.status || {};
  const waf = row.waf || {};
  const as = row.assets || {};
  const at = row.attribution || {};
  return (
    <dl class="wp-kv wp-inv-sum" data-testid="ip-metrics-kv">
      <dt>Seen</dt><dd>{fmtTime(row.first_seen)} {"\u2192"} {fmtTime(row.last_seen)}</dd>
      <dt>Duration</dt><dd>{fmtDur(row.duration_s)} ({fmtDur(row.active_s)} active) {"\u00b7"} {fmtNum(row.days_seen)} {row.days_seen === 1 ? "day" : "days"}</dd>
      <dt>Baseline</dt><dd title={BASELINE_NOTE[row.baseline] || ""}>{BASELINE_LABEL[row.baseline] || row.baseline}</dd>
      <dt>Traffic</dt><dd data-testid="ip-metrics-requests">{fmtNum(row.requests)} requests in {fmtNum(row.sessions)} {row.sessions === 1 ? "session" : "sessions"} {"\u00b7"} in {fmtBytes(row.bytes_in)} {"\u00b7"} out {fmtBytes(row.bytes_out)}</dd>
      <dt>Status mix</dt><dd><MixBar label="Requests by status" parts={[
        { key: "2xx", label: "2xx", value: st["2xx"] || 0, color: t.critical }, { key: "3xx", label: "3xx", value: st["3xx"] || 0, color: t.serious },
        { key: "4xx", label: "4xx", value: st["4xx"] || 0, color: t.base }, { key: "5xx", label: "5xx", value: st["5xx"] || 0, color: t.s4 },
        ...(st.none ? [{ key: "none", label: "no status", value: st.none, color: t.grid }] : [])]} /></dd>
      <dt>WAF</dt><dd>{data?.waf === false ? <span class="wp-muted">no WAF logs</span>
        : <>blocked {fmtNum(waf.block)}{waf.detect ? ` \u00b7 detection mode ${fmtNum(waf.detect)}` : ""} {"\u00b7"} logged {fmtNum(waf.log)} {"\u00b7"} allowed {fmtNum(waf.allow)}{waf.challenge ? ` \u00b7 challenged ${fmtNum(waf.challenge)}` : ""} {"\u00b7"} <b>{fmtNum(row.success_after_block)}</b> answered 2xx/3xx after a block (status-inferred)</>}</dd>
      <dt>Entra sign-ins</dt><dd>{row.signins ? `${fmtNum(row.signins.failed)} failed \u00b7 ${fmtNum(row.signins.ok)} succeeded` : <span class="wp-muted">{data?.signin === false ? "no sign-in logs" : "none"}</span>}</dd>
      <dt>Verdict</dt><dd data-testid="ip-metrics-verdict"><span class="wp-row" style={{ gap: "12px" }}>{row.verdict ? <Verdict verdict={row.verdict} /> : <span class="wp-muted">{row.anomalies ? "not triaged" : "no anomaly"}</span>}{row.max_risk !== null && <Risk score={row.max_risk} />}<span class="wp-muted">{fmtNum(row.anomalies)} {row.anomalies === 1 ? "anomaly" : "anomalies"}</span></span></dd>
      {row.classify && <><dt>Execution</dt><dd data-testid="ip-metrics-exec">{Object.entries(row.classify.exec || {}).map(([k, n]) => `${EXEC_LABEL[k] || k} ${fmtNum(n)}`).join(", ")}
        {" \u00b7 "}{AI_LABEL[row.classify.ai] || ""}{accountsText(row.classify) ? <span title={ACCOUNTS_NOTE}>{` \u00b7 ${accountsText(row.classify)}`}</span> : ""}
        {" \u00b7 "}24 h peak {fmtNum(row.classify.r24h_max)} requests{row.classify.resumed ? ` \u00b7 ${fmtNum(row.classify.resumed)} resumed` : ""}
        {row.classify.sched_period_s ? ` \u00b7 every ${fmtDur(row.classify.sched_period_s)}` : ""}{row.classify.post_limit_mode ? ` \u00b7 after a limit: ${row.classify.post_limit_mode}` : ""}
        <div class="wp-small wp-muted">{IP_EXEC_NOTE} This address had {fmtNum(row.classify.sessions)} {row.classify.sessions === 1 ? "session" : "sessions"}.</div></dd></>}
      <dt>CISA ARTEX</dt><dd><CisaLine c={row.cisa} data={data} /></dd>
      <dt>Attacks</dt><dd>{row.attacks?.length ? <span class="wp-ev">{row.attacks.map((a) => <span class="wp-tag" key={a.id} title={`${a.id}: ${fmtNum(a.requests)} requests, blocked ${fmtNum(a.blocked)}, failed ${fmtNum(a.failed)}, answered 2xx/3xx (status-inferred) ${fmtNum(a.succeeded)}${a.corroborated ? `, corroborated by host telemetry in ${fmtNum(a.corroborated)} campaign(s)` : ""}`}>{patternLabel(a.id)}{a.mitre?.length ? ` \u00b7 ${a.mitre.join(", ")}` : ""}</span>)}</span> : none}</dd>
      <dt>Stages</dt><dd>{list(row.stages, stageLabel) || none}{row.mitre?.length ? <div class="wp-small wp-muted wp-mono">{row.mitre.join(", ")}</div> : null}</dd>
      <dt>Assets</dt><dd data-testid="ip-metrics-assets">{hostsText(as)}
        {as.apim_apis?.length ? <div>APIs: {as.apim_apis.map((h) => capText(h)).join(", ")}</div> : null}
        {as.app_sites?.length ? <div>Sites: {as.app_sites.map((h) => capText(h)).join(", ")}</div> : null}
        {as.origins?.length ? <div>Origins: {as.origins.map((h) => capText(h)).join(", ")}</div> : null}</dd>
      <dt>Direct to origin</dt><dd>{row.direct_to_origin ? <span class="wp-tag attack">yes, around Front Door</span> : "no"}</dd>
      <dt>Azure resources</dt><dd data-testid="ip-metrics-resources">{row.resources?.length ? <ul class="wp-reslist">{row.resources.map((x) => (
        <li key={`${x.type}|${x.id}`}><span class="wp-tag">{RES_TYPE_LABEL[x.type] || x.type}</span> <span class="wp-mono" title={capText(x.id, 512)}>{capText(x.name || x.id, 60)}</span>
          {x.resource_group ? <span class="wp-muted wp-small"> in {capText(x.resource_group, 60)}</span> : null}
          <span class="wp-small"> {"\u00b7"} {fmtNum(x.requests)} req{x.blocked ? `, ${fmtNum(x.blocked)} blocked` : ""}</span> <PortalLink id={x.id} /></li>))}
        {row.resources_more ? <li class="wp-muted">and {fmtNum(row.resources_more)} more</li> : null}</ul> : none}</dd>
      <dt>Devices</dt><dd>{row.devices?.length ? row.devices.map((d) => capText(d)).join(", ") : <span class="wp-muted">{data?.defender === false ? "no Defender logs" : "none"}</span>}</dd>
      <dt>Campaigns</dt><dd>{row.campaigns?.length ? <span class="wp-ev">{row.campaigns.map((c) => <button key={c} class="wp-link wp-mono" type="button" onClick={() => onCampaign(c)}>{c}</button>)}
        {row.full_chain && <span class="wp-tag full" data-testid="ip-metrics-full-chain">{fullChainLabel(row)}</span>}</span> : none}</dd>
      <dt>Aggressiveness</dt><dd title={AGGR_NOTE}>{AGGR_LABEL[row.aggressiveness] || row.aggressiveness} {"\u00b7"} {fmtNum(row.paths)} paths, {fmtNum(row.paths_per_min, 2)}/min</dd>
      <dt>Detect, block</dt><dd>{row.first_malicious ? <>first malicious {fmtTime(row.first_malicious)}: looked normal for {fmtDur(row.time_to_detect_s)}, blocked {row.time_to_block_s !== null ? `${fmtDur(row.time_to_block_s)} later` : ttbText(row, data)}</> : <span class="wp-muted">no malicious request</span>}</dd>
      <dt>Attribution</dt><dd>{fmtPct(at.direct_share, 0)} direct ({fmtNum(at.direct)}) {"\u00b7"} {fmtNum(at.forwarded)} via a trusted forwarded-for header{at.spoofed_claims ? ` \u00b7 ${fmtNum(at.spoofed_claims)} spoofed claims` : ""}</dd>
      {(row.asn || row.country) && <><dt>ASN / geo</dt><dd>{capText(row.asn || DASH, 40)} {"\u00b7"} {capText(row.country || DASH, 40)}</dd></>}
    </dl>
  );
}

export function IpMetrics({ r }) {
  const { api, run, investigate, openCampaign } = useContext(Ctx);
  const ip = addressOf(r);
  const kind = ip ? "ip" : r?.kind === "cidr" ? "cidr" : null;
  const addrs = kind === "cidr" ? [...new Set((r.entities || []).filter((e) => e.kind === "ip" && e.entity.startsWith("ip:"))
    .map((e) => e.entity.slice(3).split("|", 1)[0]))] : [];
  const can = !!run && api.can("ipRow");
  const key = `${run?.runId}|${kind}|${ip || addrs.join(",")}`;
  // the answer carries the key it is for: while a new query loads, the last one's is not shown
  const res = useAsync(() => (!can || !kind ? null : (kind === "ip" ? api.q("ipRow", { ip }) : api.q("ipRows", { ips: addrs })).then((x) => ({ ...x, key }))), [key, can]);
  if (!can || !kind) return null;
  const d = res.data && res.data.key === key ? res.data : null;
  const title = kind === "ip" ? "Metrics" : `Metrics of the listed addresses in the range`;
  return (
    <Card title={title} id="ip-metrics" sub={kind === "ip" ? "This address's Threat IPs row: every number comes from this run's records." : "The Threat IPs rows of the addresses in the range."}>
      <div data-testid="ip-metrics">
        {!d ? <div class="wp-muted">Loading{"\u2026"}</div>
          : d.available === false ? <div class="wp-muted">{noRowText({ reason: "no_ips" })}</div>
            : kind === "ip" ? (d.row ? <Row row={d.row} data={d.data} onCampaign={openCampaign} /> : <>
              <div class="wp-muted" data-testid="ip-metrics-none">{noRowText(d)}</div>
              {d.cisa?.length > 0 && <div class="wp-small" style={{ marginTop: "6px" }} data-testid="ip-metrics-cisa-extra">
                <b>CISA ARTEX:</b> the address is on the rule's IP list ({d.cisa.map((x) => x.id).join(", ")}), seen in {cisaSourcesText(d.cisa) || "the logs"} without a web session.</div>}</>)
              : d.rows?.length ? <div class="wp-table-wrap" style={{ maxHeight: "300px" }}><table class="wp-table" aria-label="Addresses in the range">
                <thead><tr><th>IP</th><th>Verdict</th><th class="num">Risk</th><th class="num">Reqs</th><th>Types (MITRE)</th><th>CISA</th><th class="num">Time to block</th></tr></thead>
                <tbody>{d.rows.map((x) => <tr key={x.ip} class="clickable" tabIndex={0} onClick={() => investigate(x.ip)} onKeyDown={(e) => { if (e.key === "Enter") investigate(x.ip); }}>
                  <td class="wp-mono">{x.ip}</td><td>{x.verdict ? <Verdict verdict={x.verdict} /> : <span class="wp-muted">{DASH}</span>}</td><td class="num">{x.max_risk ?? DASH}</td>
                  <td class="num">{fmtNum(x.requests)}</td><td class="wp-wrap">{typesText(x) || DASH}</td><td>{x.cisa ? <CisaBadge c={x.cisa} compact /> : ""}</td><td class="num">{ttbText(x, null)}</td></tr>)}</tbody></table></div>
                : <div class="wp-muted">No listed address in this range.</div>}
      </div>
    </Card>
  );
}
