// The Splunk context panel of one address (design ctx 11.2), in Investigate under the Metrics
// card: "Used in scoring" (the ip_intel entries that fed WEB-031) and "Context only" (ES
// notables, ES threat matches, ES risk), the Incident Review link and "Copy event id" per
// notable. Every Splunk string is rendered as a text node (TI descriptions are never linked);
// "no access" or "lookup failed" never reads as 0.
import { useContext } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, CopyButton, useAsync } from "./basic.jsx";
import { fmtNum, fmtTime, DASH } from "../format.js";
import { capText } from "../views/ips.jsx";
import { incidentReviewUrl, notablesSearchUrl, linksAllowed } from "../model/context.js";

const nowS = () => Math.floor(Date.now() / 1000);

/** The links of one notable: Incident Review (built in code, same origin) and Copy event id. */
export function NotableLinks({ q, allowed, env, toast }) {
  const href = allowed ? incidentReviewUrl({ eventId: q.eventId, eventTime: q.eventTime, location: globalThis.location, root: env?.root || "" }) : null;
  // the reason a disabled link is off, in the visible span's screen reader text too (not only a title)
  const irOff = q.eventId ? "unavailable here, it opens inside Splunk Web on the ES site this report came from" : "unavailable, this notable has no usable event id";
  return (
    <span class="wp-ctx-links">
      {href ? <a class="wp-link" href={href} target="_blank" rel="noopener noreferrer" data-testid="ctx-ir-link" aria-label="Open in Incident Review (a new tab)" title="Open this notable in ES Incident Review (a new tab)">Review</a>
        : <span class="wp-muted" data-testid="ctx-ir-off" title={`Incident Review: ${irOff}`}>Review<span class="wp-sr"> (Incident Review: {irOff})</span></span>}
      {q.eventId && <CopyButton label="Copy id" ariaLabel="Copy id (the notable's event id)" toast={toast} text={q.eventId} title="Copy the notable's event id (ES 8: paste it in the analyst queue's search)" />}
    </span>
  );
}

/** "2026-12-16 04:42:16Z" that wraps between the date and the time only (a narrow panel). */
function WrapTime({ t }) {
  const s = fmtTime(t);
  const i = s.indexOf(" ");
  return i < 0 ? s : <><span class="nw">{s.slice(0, i)}</span> <span class="nw">{s.slice(i + 1)}</span></>;
}

function Reason({ s, what }) {
  return <div class="wp-small wp-muted" data-testid={`ctx-${what}-na`}>{s.failed ? "lookup failed" : DASH}: {s.reason}</div>;
}

export function ContextPanel({ ip }) {
  const { api, run, env, toast, ctxGen } = useContext(Ctx);
  const can = !!run && api.can("ctxPanel");
  const key = `${run?.runId}|${ip}|${ctxGen || 0}`;
  const res = useAsync(() => (can && ip ? api.q("ctxPanel", { ip, now: nowS() }).then((x) => ({ ...x, key })) : null), [key, can]);
  const p = res.data && res.data.key === key ? res.data : null;
  if (!can || !p || !p.available) return null;
  const allowed = linksAllowed({ es: p.es }, { inSplunk: !!env?.inSplunk, readOnly: !!run?.readOnly, siteEs: null });
  const sub = `${p.asOf.text}${p.asOf.stale ? " (stale: refresh)" : ""}. Notables and risk never change a verdict; only threat intel entries that fed WEB-031 are scored.`;
  if (!p.inScope) {
    return (
      <Card title="Splunk context" id="ip-context" sub={sub}>
        <div class="wp-muted" data-testid="ctx-not-in-scope">Not looked up: only the listed Threat IPs are ({fmtNum(p.scope.looked_up)} of {fmtNum(p.scope.rows)}).</div>
      </Card>
    );
  }
  const { ti, notables: nb, risk, activity } = p;
  const searchHref = allowed ? notablesSearchUrl({ ip: p.ip, fields: ["src", "src_ip", "dest", "dest_ip", "risk_object", "threat_object"], location: globalThis.location, root: env?.root || "", app: env?.app || "webprint" }) : null;
  return (
    <Card title="Splunk context" id="ip-context" sub={sub}>
      <div data-testid="ctx-panel" class={p.stale ? "wp-ctx-stale" : ""}>
        <h3 data-testid="ctx-scored">Used in scoring</h3>
        {!ti.ok ? <Reason s={ti} what="ti" />
          : ti.mode !== "feed" ? <div class="wp-small wp-muted">ip_intel is shown but not used for scoring in this run (mode: {ti.mode}).</div>
            : !ti.hit ? <div class="wp-small">Not on ip_intel: nothing fed WEB-031 for this address.</div>
              : <TiEntries ti={ti} scored />}
        <h3 data-testid="ctx-context-only">Context only (not scored)</h3>
        {ti.ok && ti.mode === "display" && ti.hit && <TiEntries ti={ti} scored={false} />}
        {!nb.ok ? <Reason s={nb} what="notables" /> : <Notables nb={nb} allowed={allowed} env={env} toast={toast} stale={p.stale} />}
        {nb.ok && nb.tm > 0 && <div class="wp-small" data-testid="ctx-tm"><b>ES threat match:</b> {fmtNum(nb.tm)} notables from threat intel rules ({nb.tmRules.map((x) => capText(x, 80)).join(", ")}): they count as coverage, not as corroboration.</div>}
        {activity && (activity.ok ? (activity.n > 0 ? <div class="wp-small" data-testid="ctx-activity">ES threat matches: {fmtNum(activity.n)} in {activity.collections.map((x) => capText(x, 60)).join(", ")} ({fmtTime(activity.first)} {"\u2192"} {fmtTime(activity.last)})</div> : null)
          : <Reason s={activity} what="activity" />)}
        <div class="wp-small" data-testid="ctx-risk">{!risk.ok ? <Reason s={risk} what="risk" /> : <>
          ES risk score {fmtNum(risk.score)} (as risk object){risk.events.threat ? ` \u00b7 as threat object: ${fmtNum(risk.events.threat)} events, no score` : ""}{risk.events.other ? ` \u00b7 in another field: ${fmtNum(risk.events.other)} events` : ""}
          {risk.rules.length > 0 && <ul class="wp-ctx-list">{risk.rules.map((x, i) => <li key={i}><span title={x.rule}>{capText(x.rule, 90)}</span> <span class="wp-muted">{x.side} {"\u00b7"} {fmtNum(x.n)} events{x.score ? ` \u00b7 ${fmtNum(x.score)}` : ""}</span></li>)}</ul>}</>}</div>
        {nb.ok && <div class="wp-small">Near this IP's activity: {nb.near ? "yes" : "no"}{p.shared ? " \u00b7 shared address (20 or more sessions): notables may be about other users of it" : ""}</div>}
        {searchHref && <div class="wp-small"><a class="wp-link" href={searchHref} target="_blank" rel="noopener noreferrer" data-testid="ctx-search-link">Show this address's notables in Search</a></div>}
      </div>
    </Card>
  );
}

function TiEntries({ ti, scored }) {
  return (
    <div data-testid={scored ? "ctx-ti" : "ctx-ti-display"}>
      <ul class="wp-ctx-list">{ti.entries.map((e, i) => (
        <li key={i}><span class="wp-mono">{e.entry}</span> <span class="wp-tag">{e.key}</span> <span class="wp-muted">weight {e.weight ?? "none"}{scored ? (e.fed ? " \u00b7 fed WEB-031" : " \u00b7 not fed") : " \u00b7 not scored"}</span>
          {e.description ? <div class="wp-small wp-ctx-desc" data-testid="ctx-ti-desc">{e.description}</div> : null}</li>))}
        {ti.more > 0 && <li class="wp-muted">and {fmtNum(ti.more)} more entries</li>}</ul>
      {ti.seenIn.length > 0 && <div class="wp-small">Seen in: {ti.seenIn.join(" / ")}</div>}
      {ti.attribution && <div class="wp-small" data-testid="ctx-attribution">{ti.attribution}</div>}
    </div>
  );
}

function Notables({ nb, allowed, env, toast, stale }) {
  const sides = Object.entries(nb.bySide).map(([k, v]) => `${k === "src" ? "as source" : k === "dest" ? "as destination" : k === "object" ? "as risk object" : "other field"} ${fmtNum(v)}`).join(", ");
  return (
    <div data-testid="ctx-notables">
      <div class="wp-small">ES notables: <b>{fmtNum(nb.n)}</b>{nb.n > 0 && !nb.raw ? <> ({nb.open === null || nb.open === undefined ? "open unknown" : `${fmtNum(nb.open)} open`})</> : null}
        {" \u00b7 "}before the window {fmtNum(nb.prior)} {"\u00b7"} during {fmtNum(nb.in)} {"\u00b7"} after {fmtNum(nb.after)} (raised later){sides ? ` \u00b7 ${sides}` : ""}
        {nb.raw ? <span class="wp-muted"> {"\u00b7"} read without the ES notable macro: no workflow status</span> : null}</div>
      {nb.rules.length > 0 && <div class="wp-table-wrap" style={{ maxHeight: "320px" }}><table class="wp-table wp-ctx-nb" aria-label="ES notables of this address" data-testid="ctx-notables-table">
        <thead><tr><th scope="col">Rule</th><th scope="col">Sides</th><th scope="col" class="num">Count</th><th scope="col" title="Notables raised before the window, during it and after it (raised later)" aria-label="Before / during / after the window">Before / in / after</th><th scope="col" class="num">Open</th><th scope="col" class="num">{nb.urgencyLabel}</th><th scope="col">Status</th><th scope="col">Owner</th><th scope="col">Last</th><th scope="col">Links</th></tr></thead>
        <tbody>{nb.rules.map((q, i) => (
          <tr key={i}>
            <td class="wp-wrap" title={q.rule}>{capText(q.title, 90)}</td>
            <td class="wp-small">{q.sides.join(", ") || DASH}</td>
            <td class="num">{fmtNum(q.n)}</td>
            <td class="wp-small nw">{fmtNum(q.prior)} / {fmtNum(q.in)} / {fmtNum(q.after)}</td>
            <td class={`num${stale ? " wp-stale" : ""}`}>{q.open === null || q.open === undefined ? "?" : fmtNum(q.open)}</td>
            <td class="num">{fmtNum(q.urgency)}</td>
            <td class={`wp-small${stale ? " wp-stale" : ""}`} title={q.disposition || ""}>{q.status ? capText(q.status, 40) : DASH}</td>
            <td class={`wp-small${stale ? " wp-stale" : ""}`}>{q.owner || DASH}</td>
            <td class="wp-small"><WrapTime t={q.eventTime ?? q.last} /></td>
            <td><NotableLinks q={q} allowed={allowed} env={env} toast={toast} /></td>
          </tr>))}</tbody></table></div>}
      {(nb.rulesMore > 0 || nb.rulesCut > 0) && <div class="wp-small wp-muted">and {fmtNum(nb.rulesMore + nb.rulesCut)} more rules not listed</div>}
    </div>
  );
}
