// The Assets view's pinned detail (DESIGN.md 27, contract 10 "Pinned detail"): every field of the
// pinned cell (or of a row's "other") as text nodes, and the ways on: Investigate the address on
// the cell's hosts, the Threat IPs row, the Azure portal; a campaign's sample addresses; Threat IPs
// filtered to the resource for "other". Click targets are validated IP literals or K ids only.
import { fmtNum, fmtTime, DASH } from "../format.js";
import { portalUrl } from "../../engine/azres.js";
import { LAYER_LABEL, outcomeLabel, cellReasons, statusClasses, safeQuery, ipsResourceOf, F } from "../model/assets.js";
import { campMarkText } from "../model/context.js";

/** "09:00:00 UTC" (with the date on multi-day windows). */
export function assetTime(t, multiDay) {
  if (!t) return DASH;
  const s = fmtTime(t);
  if (s === DASH) return s;
  return `${multiDay ? s.slice(5, 19) : s.slice(11, 19)} UTC`;
}
export const multiDayOf = (m) => (m.buckets || 0) * (m.unit === "hour" ? 3600 : 86400) > 86400;

const Kv = ({ k, children }) => <div><span class="k">{k}</span> {children}</div>;

export function AssetDetail({ m, pinned, other, onInvestigate, onIps, onCampaign, onClose, ctx = null, anomalousOnly = false }) {
  if (!pinned) return null;
  const multi = multiDayOf(m);
  if (pinned.kind === "other") {
    const row = m.rows[pinned.row], o = other[pinned.row];
    if (!row || !o) return null;
    const res = ipsResourceOf(row);
    return (
      <div class="wp-apin" data-testid="asset-detail" role="region" aria-label={`Other on ${row.display}`}>
        <h3>Other {"\u00d7"} {row.display}</h3>
        <div class="kv">
          <Kv k="Addresses">{o.ips === null ? DASH : fmtNum(o.ips)}</Kv>
          <Kv k="Requests">{fmtNum(o.requests)}</Kv>
          <Kv k="Blocked">{fmtNum(o.blocked)}</Kv>
          <Kv k="Outcome (address pairs)">seen {fmtNum(o.oc[0])} {"\u00b7"} denied {fmtNum(o.oc[1])} {"\u00b7"} got through {fmtNum(o.oc[2])}</Kv>
          <Kv k="Distinct paths">{DASH} (not derivable for other)</Kv>
        </div>
        <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }} data-testid="asset-other-what">Engagement not represented by a shown column: {anomalousOnly ? `${m.data?.cisa ? "addresses neither anomalous nor CISA" : "non-anomalous addresses"}, ` : ""}columns cut by the report caps, and thin-only sessions (also of shown addresses).</p>
        <div class="act">
          {res && <button class="wp-btn sm primary" type="button" data-testid="asset-ips" onClick={() => onIps(res)}>Threat IPs on {row.display}{row.virtual ? " (blocked)" : ""}</button>}
          <button class="wp-btn sm" type="button" onClick={onClose}>Close</button>
        </div>
      </div>
    );
  }
  const c = m.cells[pinned.cell];
  if (!c) return null;
  const col = m.cols[c.col], row = m.rows[c.row];
  const isCamp = col.kind === 1;
  const ipOk = !isCamp && safeQuery(col.key);
  const sample = isCamp ? (col.sample || []).filter(safeQuery).slice(0, 8) : [];
  const more = isCamp ? Math.max(0, (col.members || 0) - sample.length) : 0;
  const why = cellReasons(c);
  const st = statusClasses(c);
  const url = row.folded ? null : portalUrl(row.id);
  const hosts = (c.hosts || []).map(String);
  // the cell lists the 4 smallest hosts; past that, a host filter would hide sessions on the others
  const hostsCut = !!c.hosts_more;
  const invHosts = hostsCut ? [] : hosts;
  const partial = (c.partial || 0) > 0;
  const head = isCamp ? `${col.key} \u00d7${fmtNum(col.members)} IPs` : col.key;
  const rules = c.rules || [];
  // the ES compact line of an address column in the context scope, or the campaign's member
  // count (design ctx 11.6); nothing without report.context
  // the Kv key names it "Splunk context": the line drops compactLine's own "ES context: " prefix
  const esLine = !ctx?.available ? null : isCamp ? (campMarkText(ctx.camps?.[col.key]) ? `${campMarkText(ctx.camps[col.key]).slice(2)} (of its listed members)` : null)
    : ctx.lines?.[col.key] ? ctx.lines[col.key].replace(/^ES context: /, "") : null;
  return (
    <div class="wp-apin" data-testid="asset-detail" role="region" aria-label={`${head} on ${row.display}`}>
      <h3>{head} {"\u00d7"} {row.display} {"\u2014"} <span class={`o${c.outcome}`}>{outcomeLabel(c)}</span></h3>
      <div class="kv">
        <Kv k="Resource">{row.display} ({LAYER_LABEL[row.layerName] || row.layerName})</Kv>
        {why.length > 0 && <Kv k="Why">{why.join("; ")}</Kv>}
        <Kv k="Requests">{fmtNum(c.requests)}{c.joined ? ` (${fmtNum(c.joined)} via Front Door)` : ""}</Kv>
        <Kv k="Distinct paths">{c.paths === null || c.paths === undefined ? DASH : `${c.flags & F.PATHS_EST ? "~" : ""}${fmtNum(c.paths)}`}</Kv>
        <Kv k="Status">{st.length ? st.map(([k, n]) => `${k} ${fmtNum(n)}`).join(" \u00b7 ") : DASH}</Kv>
        <Kv k="Blocked">{fmtNum(c.blocked)}{c.waf_detect ? ` \u00b7 WAF detect ${fmtNum(c.waf_detect)}` : ""}</Kv>
        <Kv k="2xx/3xx answered">{partial ? "not known (partial)" : fmtNum(c.ok || 0)}</Kv>
        <Kv k={"\u25b2 2xx/3xx after a block"}>{partial ? "not known (partial)" : fmtNum(c.sab || 0)}</Kv>
        <Kv k="WAF rules">{rules.length ? `${rules.map(([l, n]) => `${l} (${fmtNum(n)})`).join(", ")}${c.rules_more ? ` +${fmtNum(c.rules_more)} more` : ""}` : DASH}</Kv>
        <Kv k={"ATT&CK"}>{c.mitre?.length ? `${c.mitre.map((id) => (m.mitre[id] ? `${id} ${m.mitre[id]}` : id)).join(", ")}${c.mitre_more ? ` +${fmtNum(c.mitre_more)} more` : ""}` : DASH}</Kv>
        {m.data.cisa && <Kv k="CISA">{c.flags & F.CISA ? `indicator on this resource (${fmtNum(c.iocq)} qualifying of ${fmtNum(c.ioc)} hit requests)`
          : c.flags & F.CISA_WEAK ? `indicator (not counted: weak, blocked or authorized; ${fmtNum(c.ioc)} hit requests)` : "none"}</Kv>}
        {c.oc && <Kv k={row.folded ? "Address-resource pairs" : "Addresses"}>seen {fmtNum(c.oc[0])} {"\u00b7"} denied {fmtNum(c.oc[1])} {"\u00b7"} got through {fmtNum(c.oc[2])}</Kv>}
        <Kv k="First / last">{assetTime(c.first, multi)} {"\u2192"} {assetTime(c.last, multi)}</Kv>
        <Kv k="Hosts"><span class="wp-ahosts">{hosts.length ? hosts.map((h, i) => <span key={h} class="wp-mono">{h}{i < hosts.length - 1 ? ", " : ""}</span>) : DASH}{hostsCut && <span class="wp-muted"> and more</span>}</span></Kv>
        {esLine && <Kv k="Splunk context"><span data-testid="asset-es-line">{esLine}</span> <span class="wp-muted">(display only: never an outcome or risk input)</span></Kv>}
        {partial && <Kv k="Partial">{fmtNum(c.partial)} sessions from an older aggregate without per-resource detail</Kv>}
      </div>
      <div class="act">
        {ipOk && <button class="wp-btn sm primary" type="button" data-testid="asset-investigate"
          title={hostsCut ? "The cell lists 4 of its hosts: every session of the address is shown" : "Only sessions with a request to one of the hosts (each session lists up to 25 edges)"}
          onClick={() => onInvestigate(col.key, { hosts: invHosts, resource: row.key, resourceName: row.display })}>Investigate {col.key}{invHosts.length ? " on these hosts" : hostsCut ? " (all hosts)" : ""}</button>}
        {ipOk && <button class="wp-btn sm" type="button" data-testid="asset-ips-row" onClick={() => onIps({ ip: col.key })}>Threat IPs row</button>}
        {isCamp && sample.length > 0 && <button class="wp-btn sm primary" type="button" data-testid="asset-investigate"
          onClick={() => onInvestigate(sample.join(" "), { hosts: invHosts, resource: row.key, resourceName: row.display })}>Investigate {fmtNum(sample.length)} sample IPs</button>}
        {isCamp && safeQuery(col.key) && <button class="wp-btn sm" type="button" data-testid="asset-campaign" onClick={() => onCampaign(col.key)}>{more ? `+${fmtNum(more)} more, open campaign` : "Open campaign"}</button>}
        {url && <a class="wp-btn sm" href={url} target="_blank" rel="noopener noreferrer" data-testid="asset-portal">{row.virtual ? "Open the Front Door profile in Azure portal" : "Open in Azure portal"}</a>}
        <button class="wp-btn sm" type="button" onClick={onClose}>Close</button>
      </div>
    </div>
  );
}
