// The Assets view's left strip (DESIGN.md 27, contract 10 "Strip"): one HTML row per resource,
// 26 px high (ASSET_ROW_H, shared with the chart rows), with the header as tall as the chart's
// rotated column labels so the rows line up. Names are text nodes (middle ellipsis, the full id
// in the title); a portal link only for a strict Azure resource id.
import { portalUrl } from "../../engine/azres.js";
import { fmtNum, DASH } from "../format.js";
import { LAYER_LABEL, midEllipsis } from "../model/assets.js";
import { ASSET_ROW_H } from "../charts.jsx";

const pct = (x) => (x === null || x === undefined ? DASH : `${(x * 100).toFixed(1)}%`);
const BACKEND_TITLE = "blocking happens at Front Door / WAF";

export function stripName(x) {
  if (x.folded) return { text: `+${fmtNum(x.folded)} more`, title: `${fmtNum(x.folded)} more ${LAYER_LABEL[x.layerName] || x.layerName} resources beyond the row cap` };
  // a virtual row keeps its "WAF on " prefix whole and shortens only the Front Door name
  if (x.virtual && String(x.display).startsWith("WAF on ")) return { text: `WAF on ${midEllipsis(String(x.display).slice(7), 11)}`, title: String(x.id || x.key || x.display) };
  return { text: midEllipsis(x.display, 18), title: String(x.id || x.key || x.display) };
}

function Name({ x }) {
  const n = stripName(x);
  if (x.folded || x.virtual) return <span class="virt" title={n.title}>{n.text}</span>;
  const url = portalUrl(x.id);
  const cat = x.by_category ? <span class="cat" title={`Not one of the five known providers (${x.provider || "unknown"}): grouped by category`}>cat</span> : null;
  if (!url) return <span title={n.title}>{n.text}{cat}</span>;
  return <><a href={url} target="_blank" rel="noopener noreferrer" title={`${n.title} (open in the Azure portal)`}>{n.text}</a>{cat}</>;
}

/**
 * rows: visible row indexes; collapsed: Set of collapsed layer indexes (rows past 30 only);
 * compact: fewer columns (narrow containers); labelH: header height in px.
 */
export function AssetStrip({ m, rows, labelH, compact = false, collapsible = false, collapsed, onToggleLayer }) {
  const first = new Set();
  let prev = -1;
  for (const ri of m.rows.map((x) => x.index)) { if (m.rows[ri].layer !== prev) { first.add(ri); prev = m.rows[ri].layer; } }
  const hiddenIn = (layer) => m.rows.filter((x) => x.layer === layer).length - 1;
  return (
    <div class="wp-astrip" data-testid="asset-strip">
      <table aria-label="Assets by layer">
        <thead><tr style={{ height: `${labelH}px` }}>
          <th class="l" scope="col">Layer</th><th class="l" scope="col">Asset</th>
          <th scope="col" title="Addresses that engaged the asset (with a cell or thin sessions only)">IPs</th>
          {!compact && <th scope="col" title="Addresses with thin sessions only (under 3 requests): never in a column">thin</th>}
          <th scope="col">Anomalous IPs</th>
          <th scope="col" title={BACKEND_TITLE}>% blocked</th>
          {!compact && <th scope="col" title="Share of the requests answered 401 or 403">% 401/403</th>}
          <th scope="col" title="Addresses answered 2xx/3xx after a WAF block (requests in the cell title)">Blocked{"\u2192"}2xx IPs</th>
          {!compact && <th scope="col" title="Distinct paths (~ an estimate)">Paths</th>}
          <th class="l" scope="col" title="Risk relative to this run's addresses (0-100)">Risk</th>
        </tr></thead>
        <tbody>{rows.map((ri, k) => {
          const x = m.rows[ri];
          const isFirst = first.has(ri);
          const label = LAYER_LABEL[x.layerName] || x.layerName;
          const isCollapsed = collapsed?.has(x.layer);
          return (
            <tr key={x.key} class={isFirst && k ? "sep" : ""} style={{ height: `${ASSET_ROW_H}px` }} data-row={ri}>
              <td class="l layer">{isFirst ? (collapsible && hiddenIn(x.layer) > 0
                ? <button type="button" aria-expanded={isCollapsed ? "false" : "true"} title={isCollapsed ? `Show the ${label} rows` : `Collapse the ${label} rows`}
                  onClick={() => onToggleLayer(x.layer)}>{isCollapsed ? "\u25b8" : "\u25be"} {label}{isCollapsed ? ` (+${hiddenIn(x.layer)})` : ""}</button>
                : label) : ""}</td>
              <td class="l"><Name x={x} /></td>
              <td title={x.ips === null ? "not counted on a folded row" : `${fmtNum(x.thin_ips)} thin-only`}>{x.ips === null ? DASH : fmtNum(x.ips)}</td>
              {!compact && <td class="na">{x.thin_ips === null ? DASH : fmtNum(x.thin_ips)}</td>}
              <td>{x.anomalous_ips === null ? DASH : fmtNum(x.anomalous_ips)}</td>
              <td class={x.blocked_share === null ? "na" : ""} title={x.blocked_share === null ? BACKEND_TITLE : `${fmtNum(x.blocked)} of ${fmtNum(x.requests)} requests`}>{pct(x.blocked_share)}</td>
              {!compact && <td>{pct(x.denied_share)}</td>}
              <td title={`${fmtNum(x.sab)} requests`}>{fmtNum(x.sab_ips)}</td>
              {!compact && <td class={x.paths === null ? "na" : ""}>{x.paths === null ? DASH : `${x.paths_exact ? "" : "~"}${fmtNum(x.paths)}`}</td>}
              <td class="l"><span class="wp-arisk" title={`risk ${x.risk}${x.band ? ` (${x.band})` : ""}, relative to ${m.targeted ? "the targeted addresses" : "this run's addresses"}`}>
                <b><i style={{ width: `${(40 * Math.max(0, Math.min(100, x.risk || 0))) / 100}px` }} /></b>{x.risk ?? DASH}<span>{x.band || ""}</span></span></td>
            </tr>);
        })}</tbody>
      </table>
    </div>
  );
}
