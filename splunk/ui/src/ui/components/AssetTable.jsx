// The Assets Table view (DESIGN.md 27, contract 10 "Accessibility"): the accessible primary view
// of the same cells as the chart. A role="grid" table with scope headers and a roving tabindex:
// arrow keys, Home / End and PageUp / PageDown move, Enter or Space pins the cell's detail. Every
// cell's text says its outcome, requests and reasons ("Got through, 741 requests, ...").
import { useMemo, useRef, useState } from "preact/hooks";
import { fmtNum, DASH } from "../format.js";
import { outcomeShort, cellText, LAYER_LABEL, F } from "../model/assets.js";

/** The chart's glyphs as text: ▲ 2xx after a block, ◆ / ◇ CISA, "5xx" over 10%. */
export const glyphs = (c, cisa) => {
  const f = c.flags || 0, g = [];
  if (f & F.SAB) g.push("\u25b2");
  if (cisa && f & F.CISA) g.push("\u25c6"); else if (cisa && f & F.CISA_WEAK) g.push("\u25c7");
  if (f & F.X5XX) g.push("5xx");
  return g.length ? ` ${g.join(" ")}` : "";
};

export function AssetTable({ m, shown, rows, other, showOther = true, pinned, onPin }) {
  const byKey = useMemo(() => {
    const mp = new Map();
    for (const c of m.cells) mp.set(`${c.row}|${c.col}`, c);
    return mp;
  }, [m]);
  const nc = shown.length + (showOther ? 1 : 0);
  const [pos0, setPosState] = useState({ r: 0, c: 0 });
  const posRef = useRef(pos0);      // the current position, read by a key press before the next render
  const setPos = (p) => { posRef.current = p; setPosState(p); };
  // the filter or a collapsed layer can shrink the grid under the tab stop: clamp it, so the grid
  // always keeps exactly one tab stop and Enter never reads a cell past the end
  const clampPos = (p) => ({ r: Math.max(0, Math.min(rows.length - 1, p.r)), c: Math.max(0, Math.min(nc - 1, p.c)) });
  const pos = clampPos(pos0);
  const ref = useRef(null);
  const cisa = !!m.data.cisa;
  const onKey = (e) => {
    const pos = clampPos(posRef.current);
    const step = { ArrowRight: [0, 1], ArrowLeft: [0, -1], ArrowDown: [1, 0], ArrowUp: [-1, 0], PageDown: [5, 0], PageUp: [-5, 0] }[e.key];
    let r = pos.r, c = pos.c;
    if (step) { r += step[0]; c += step[1]; }
    else if (e.key === "Home") c = e.ctrlKey ? (r = 0, 0) : 0;
    else if (e.key === "End") c = e.ctrlKey ? (r = rows.length - 1, nc - 1) : nc - 1;
    else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      const ri = rows[pos.r];
      if (pos.c < shown.length) { const cell = byKey.get(`${ri}|${shown[pos.c]}`); if (cell) onPin({ kind: "cell", cell: cell.index }); }
      else onPin({ kind: "other", row: ri });
      return;
    } else return;
    e.preventDefault();
    r = Math.max(0, Math.min(rows.length - 1, r));
    c = Math.max(0, Math.min(nc - 1, c));
    setPos({ r, c });
    // every cell is in the DOM (only the tab stop moves): focus the target now, so a fast second
    // key press reads the new position
    ref.current?.querySelector(`td[data-r="${r}"][data-c="${c}"]`)?.focus();
  };
  if (!rows.length) return <div class="wp-muted">No rows.</div>;
  return (
    <div class="wp-agrid-wrap" ref={ref}>
      <table class="wp-agrid" role="grid" aria-label="Asset engagement table: resources by columns" aria-rowcount={rows.length + 1} aria-colcount={nc + 1}
        data-testid="asset-table" onKeyDown={onKey}>
        <thead><tr role="row">
          <th scope="col" role="columnheader">Asset</th>
          {shown.map((ci) => { const col = m.cols[ci]; return (
            <th key={ci} scope="col" role="columnheader" data-col={ci} title={col.kind === 1 ? `Campaign ${col.key}: ${fmtNum(col.members)} addresses` : col.key}>
              {col.kind === 1 ? <b>{col.label}</b> : col.label}</th>); })}
          {showOther && <th scope="col" role="columnheader" title="Engagement not in a shown column: non-anomalous addresses, cut columns, thin sessions">other</th>}
        </tr></thead>
        <tbody>{rows.map((ri, r) => {
          const row = m.rows[ri];
          return (
            <tr key={row.key} role="row">
              <th scope="row" role="rowheader" title={String(row.id || row.key)}>{LAYER_LABEL[row.layerName] || row.layerName}: {row.display}</th>
              {shown.map((ci, c) => {
                const cell = byKey.get(`${ri}|${ci}`);
                const focus = pos.r === r && pos.c === c;
                const sel = !!cell && pinned?.kind === "cell" && pinned.cell === cell.index;
                if (!cell) return <td key={ci} role="gridcell" class="empty" tabIndex={focus ? 0 : -1} data-r={r} data-c={c} data-row={ri} data-col={ci}
                  aria-label={`${row.display}, ${m.cols[ci].key}: no engagement`} onFocus={() => setPos({ r, c })}>{DASH}</td>;
                const text = cellText(cell, { cisa });
                return (
                  <td key={ci} role="gridcell" tabIndex={focus ? 0 : -1} data-r={r} data-c={c} data-row={ri} data-col={ci} data-outcome={cell.outcome}
                    data-requests={cell.requests} aria-selected={sel ? "true" : "false"} aria-label={`${row.display}, ${m.cols[ci].key}: ${text}`} title={text}
                    onFocus={() => setPos({ r, c })} onClick={() => { setPos({ r, c }); onPin({ kind: "cell", cell: cell.index }); }}>
                    <span class="o"><span class={`wp-asw o${cell.outcome}`} aria-hidden="true"><i /></span>{outcomeShort(cell)} {"\u00b7"} {fmtNum(cell.requests)}{glyphs(cell, cisa)}</span>
                  </td>);
              })}
              {showOther && (() => {
                const o = other[ri];
                const c = shown.length;
                const text = `${o.ips === null ? "" : `${fmtNum(o.ips)} addresses, `}${fmtNum(o.requests)} requests (seen ${fmtNum(o.oc[0])}, denied ${fmtNum(o.oc[1])}, got through ${fmtNum(o.oc[2])})`;
                return <td role="gridcell" tabIndex={pos.r === r && pos.c === c ? 0 : -1} data-r={r} data-c={c} data-row={ri} data-col="other" data-requests={o.requests}
                  aria-selected={pinned?.kind === "other" && pinned.row === ri ? "true" : "false"} aria-label={`${row.display}, other: ${text}`} title={text}
                  onFocus={() => setPos({ r, c })} onClick={() => { setPos({ r, c }); onPin({ kind: "other", row: ri }); }}>
                  {o.ips === null ? DASH : fmtNum(o.ips)} {"\u00b7"} {fmtNum(o.requests)}</td>;
              })()}
            </tr>);
        })}</tbody>
      </table>
    </div>
  );
}
