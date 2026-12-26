// A windowed table (DESIGN.md 13): fixed row height, only the visible rows (plus overscan) are in
// the DOM, rows arrive in pages from a fetcher (the engine or the report model sorts and filters
// on columns). Works the same for 100 rows or 10 million.
import { useEffect, useMemo, useRef, useState, useCallback } from "preact/hooks";

/** Rows (objects) from a columns result {colName: array}. */
export function rowsFromColumns(columns, n = null) {
  const keys = Object.keys(columns || {});
  const len = n ?? (keys.length ? columns[keys[0]].length : 0);
  const rows = new Array(len);
  for (let i = 0; i < len; i++) { const r = {}; for (const k of keys) r[k] = columns[k][i]; rows[i] = r; }
  return rows;
}

/** Pages kept in a paged table's cache (S6): a long scroll keeps only the most recent ones. */
export const MAX_PAGES = 64;

/**
 * Drop the least recently used pages of `cache` (a Map in use order: a page used again is moved
 * to the end) beyond `max`, never one of `keep` nor one still loading. → pages dropped.
 */
export function trimPages(cache, keep, max = MAX_PAGES) {
  let n = 0;
  for (const p of [...cache.keys()]) {
    if (cache.size <= max) break;
    if (keep.has(p) || cache.get(p) === "loading") continue;
    cache.delete(p); n++;
  }
  return n;
}

/** The pages a scroll window needs: [first, last] page indices for rows [top, bottom). */
export function pagesFor(top, bottom, pageSize) {
  const first = Math.floor(Math.max(0, top) / pageSize);
  const last = Math.floor(Math.max(0, bottom - 1) / pageSize);
  return [first, Math.max(first, last)];
}

/**
 * columns: [{key, label, width (px), num, render(row) → node, title(row) → string, sortable, grow}]
 *   grow: the column takes the container width the fixed columns leave free (one or more).
 * freeze: the first N columns stay in view while the table scrolls sideways.
 * fetchPage(offset, limit) → Promise<{total, columns | rows}>   (paged mode), or rows: [...] (local mode)
 * queryKey: changes when sort or filter changes (drops the page cache)
 * refreshKey: changes when the rows' content changed but not their set (late Splunk context):
 *   the loaded pages are fetched again and replaced in place; scroll and the active row stay
 * height is the most the box takes; a short result shrinks it.
 * currentKey: the row of a playback cursor (aria-current="true"; the time lapse table).
 */
export function VirtualTable({ columns, fetchPage = null, rows: localRows = null, queryKey = "", rowHeight = 30, height = 520,
  pageSize = 200, overscan = 10, onRowClick, selectedKey = null, currentKey = null, rowKey = (r) => r.session_id, sort = null, onSort = null, label = "table", freeze = 0, refreshKey = null, rowClass = null }) {
  const outer = useRef(null);
  const scroller = useRef(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [scrollLeft, setScrollLeft] = useState(0);
  const [avail, setAvail] = useState(0);              // inner width the columns can use
  const [total, setTotal] = useState(localRows ? localRows.length : 0);
  const [loaded, setLoaded] = useState(!!localRows);
  const [active, setActive] = useState(0);            // the row that holds the tab stop
  const [, force] = useState(0);
  const cache = useRef(new Map());          // page index → rows | "loading"
  const gen = useRef(0);

  useEffect(() => {
    cache.current = new Map();
    gen.current++;
    if (localRows) setTotal(localRows.length);
    else { setTotal(0); setLoaded(false); }
    if (scroller.current) scroller.current.scrollTop = 0;
    setScrollTop(0);
    setActive(0);
    force((x) => x + 1);
  }, [queryKey, localRows]);

  useEffect(() => {
    const el = outer.current;
    if (!el || typeof ResizeObserver === "undefined") return undefined;
    const measure = () => {
      const sc = scroller.current;
      const vbar = sc ? Math.max(0, sc.offsetWidth - sc.clientWidth - 2) : 0;
      setAvail(Math.max(0, el.clientWidth - 2 - vbar));
    };
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    measure();
    return () => ro.disconnect();
  }, []);

  const load = useCallback((p) => {
    if (localRows || cache.current.has(p)) return;
    cache.current.set(p, "loading");
    const g = gen.current;
    fetchPage(p * pageSize, pageSize).then((res) => {
      if (g !== gen.current) return;
      cache.current.set(p, res.rows || rowsFromColumns(res.columns));
      setTotal(res.total);
      setLoaded(true);
      force((x) => x + 1);
    }, () => { if (g === gen.current) cache.current.delete(p); });
  }, [fetchPage, localRows, pageSize]);

  // In-place refresh: keep what is shown until the new pages arrive (no scroll reset, no "Loading")
  const lastRefresh = useRef(refreshKey);
  useEffect(() => {
    if (localRows || lastRefresh.current === refreshKey) return;
    lastRefresh.current = refreshKey;
    const g = gen.current;
    for (const [p, rows] of [...cache.current.entries()]) {
      if (!Array.isArray(rows)) continue;
      fetchPage(p * pageSize, pageSize).then((res) => {
        if (g !== gen.current) return;
        cache.current.set(p, res.rows || rowsFromColumns(res.columns));
        setTotal(res.total);
        force((x) => x + 1);
      }, () => {});
    }
  }, [refreshKey]);

  // Column widths: fixed widths, plus the free width shared by the grow columns.
  const fixed = useMemo(() => columns.reduce((s, c) => s + (c.width || 120), 0), [columns]);
  const growers = columns.filter((c) => c.grow).length;
  const extra = growers && avail > fixed ? Math.floor((avail - fixed) / growers) : 0;
  const colW = (c) => (c.width || 120) + (c.grow ? extra : 0);
  const width = fixed + extra * growers;
  const lefts = [];
  for (let i = 0, x = 0; i < columns.length; i++) { lefts.push(x); x += colW(columns[i]); }
  const hbar = avail && width > avail + 1 ? 16 : 0;
  // A short result shrinks the box (at least room for the "No rows" line).
  const boxH = loaded ? Math.min(height, (Math.max(total, 2) + 1) * rowHeight + 2 + hbar) : height;
  // Without grow columns, a narrow table does not draw an empty bordered box across the card.
  const boxW = !growers && avail && width < avail ? width + 2 + (boxH < (total + 1) * rowHeight + 2 ? 16 : 0) : null;
  const vbarNow = scroller.current ? Math.max(0, scroller.current.offsetWidth - scroller.current.clientWidth - 2) : 0;
  const moreRight = scroller.current ? scrollLeft + scroller.current.clientWidth < scroller.current.scrollWidth - 2 : width > avail + 1 && avail > 0;

  const first = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const visible = Math.ceil(boxH / rowHeight) + 2 * overscan;
  const last = Math.min(Math.max(total, localRows ? 0 : 1), first + visible);
  useEffect(() => {
    if (localRows) return;
    const [a, b] = pagesFor(first, Math.max(first + 1, last), pageSize);
    const keep = new Set();
    for (let p = a; p <= b; p++) {
      keep.add(p);
      // in use: to the end of the cache's order (least recently used first)
      const c = cache.current;
      if (c.has(p)) { const v = c.get(p); c.delete(p); c.set(p, v); }
      load(p);
    }
    trimPages(cache.current, keep);
  }, [first, last, queryKey, load]);

  const rowAt = (i) => {
    if (localRows) return localRows[i];
    const page = cache.current.get(Math.floor(i / pageSize));
    return Array.isArray(page) ? page[i % pageSize] : null;
  };

  // Keyboard: one tab stop per table (the active row), arrows / Home / End / Page keys move it.
  const focusRow = (i) => {
    const el = scroller.current;
    if (!el || !total) return;
    i = Math.max(0, Math.min(total - 1, i));
    setActive(i);
    const top = (i + 1) * rowHeight, view = el.clientHeight;
    if (top - rowHeight < el.scrollTop) el.scrollTop = Math.max(0, top - rowHeight);
    else if (top + rowHeight > el.scrollTop + view) el.scrollTop = top + rowHeight - view;
    setScrollTop(el.scrollTop);
    requestAnimationFrame(() => el.querySelector(`.wp-vt-row[aria-rowindex="${i + 2}"]`)?.focus({ preventScroll: true }));
  };
  const onKeyDown = (e) => {
    if (!onRowClick || !e.target.classList?.contains("wp-vt-row")) return;
    const i = Number(e.target.getAttribute("aria-rowindex")) - 2;
    const page = Math.max(1, Math.floor((scroller.current?.clientHeight || boxH) / rowHeight) - 1);
    const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: total - 1, PageDown: i + page, PageUp: i - page }[e.key];
    if (to !== undefined) { e.preventDefault(); focusRow(to); return; }
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); const r = rowAt(i); if (r) onRowClick(r); }
  };
  const activeRow = Math.min(active, Math.max(0, total - 1));

  const cellClass = (c, j) => `c${c.num ? " num" : ""}${j < freeze ? ` frz${j === freeze - 1 ? " last" : ""}` : ""}`;
  const cellStyle = (c, j) => (j < freeze ? { width: `${colW(c)}px`, left: `${lefts[j]}px` } : { width: `${colW(c)}px` });
  const titleOf = (c, r, v) => {
    if (c.title) return c.title(r) || undefined;
    if (typeof v === "string" || typeof v === "number") return String(v);
    const raw = r[c.key];
    return typeof raw === "string" && raw ? raw : undefined;
  };
  const items = [];
  for (let i = first; i < Math.min(last, total); i++) {
    const r = rowAt(i);
    const key = r ? rowKey(r) : `loading-${i}`;
    items.push(
      <div class={`wp-vt-row${onRowClick ? "" : " static"}${r && rowClass ? ` ${rowClass(r) || ""}` : ""}`} role="row" key={key} aria-rowindex={i + 2} aria-selected={r && selectedKey !== null && key === selectedKey ? "true" : "false"}
        aria-current={r && currentKey !== null && key === currentKey ? "true" : undefined}
        style={{ top: `${(i + 1) * rowHeight}px`, height: `${rowHeight}px`, width: `${width}px` }} tabIndex={onRowClick ? (i === activeRow ? 0 : -1) : undefined}
        onFocus={onRowClick ? () => { if (i !== active) setActive(i); } : undefined}
        onClick={r && onRowClick ? () => { setActive(i); onRowClick(r); } : undefined}>
        {columns.map((c, j) => {
          if (!r) return <div class={cellClass(c, j)} role="cell" key={c.key} style={cellStyle(c, j)}>{j === 0 ? "\u2026" : ""}</div>;
          const v = c.render ? c.render(r) : r[c.key];
          return <div class={cellClass(c, j)} role="cell" key={c.key} title={titleOf(c, r, v)} style={cellStyle(c, j)}>{v}</div>;
        })}
      </div>);
  }
  return (
    <div class="wp-vt-outer" ref={outer}>
      <div class="wp-vt" ref={scroller} role="grid" aria-label={label} aria-rowcount={total + 1} style={boxW ? { height: `${boxH}px`, width: `${boxW}px` } : { height: `${boxH}px` }}
        tabIndex={onRowClick ? undefined : 0} onKeyDown={onKeyDown}
        onScroll={(e) => { setScrollTop(e.currentTarget.scrollTop); setScrollLeft(e.currentTarget.scrollLeft); }}>
        <div style={{ height: `${(total + 1) * rowHeight}px`, width: `${width}px`, position: "relative" }}>
          <div class="wp-vt-head" role="row" style={{ height: `${rowHeight}px`, width: `${width}px` }}>
            {columns.map((c, j) => {
              const can = onSort && c.sortable !== false;
              const go = () => onSort({ key: c.key, dir: sort?.key === c.key && sort.dir === "desc" ? "asc" : "desc" });
              return (
                <div class={`${cellClass(c, j)}${can ? " sortable" : ""}`} role="columnheader" key={c.key} style={cellStyle(c, j)} title={c.headTitle || c.label}
                  aria-sort={sort?.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : "none"} tabIndex={can ? 0 : undefined}
                  onClick={can ? go : undefined} onKeyDown={can ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } } : undefined}>
                  {c.label}{sort?.key === c.key ? (sort.dir === "asc" ? " \u25b2" : " \u25bc") : ""}
                </div>);
            })}
          </div>
          {items}
          {!total && <div class="wp-muted" style={{ position: "absolute", top: `${rowHeight + 8}px`, left: "12px" }}>{loaded ? "No rows" : "Loading\u2026"}</div>}
        </div>
      </div>
      {moreRight && <div class="wp-vt-fade" aria-hidden="true" style={{ height: `${Math.min(boxH - 2 - hbar, (total + 1) * rowHeight)}px`, bottom: "auto", right: `${1 + vbarNow}px` }} />}
    </div>
  );
}
