// The per-IP time lapse (time lapse design 1.3): one component, IpTimelapse, used as the
// Investigate card, in the IpDrawer opened from Threat IPs and the Graph selection panel. The
// chart and its table show the same buckets; playback moves a cursor (one series updated on the
// chart instance, never the whole option), honours prefers-reduced-motion and never autoplays.
// Every log-derived string (session ids, resource names, ES rule titles, kill-chain text) is a
// text node or goes through esc() in a tooltip.
import { useContext, useEffect, useMemo, useRef, useState, useCallback } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Seg, useAsync, forcedColors, reducedMotion } from "./basic.jsx";
import { VirtualTable } from "./VirtualTable.jsx";
import { Chart, themeVars, ipTimelapseOption, tlCursorArea, TL_OUTCOME_GLYPH } from "../charts.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { TL_TEXT } from "../labels.js";
import { download } from "../download.js";
import { strictIp, stepText, tableRows, toCsv, csvName, cursorText, TL_TABLE_COLS } from "../model/timeline.js";

/** Playback: the base tick (ms) at 1x, the speeds offered, the shortest tick with reduced motion */
export const TL_TICK_MS = 700;
export const TL_SPEEDS = [0.5, 1, 2, 4];
export const TL_REDUCED_TICK_MS = 1500;
/** The tick of a speed: base / speed, at least 1.5 s with reduced motion */
export const tickMs = (speed, reduced) => Math.max(reduced ? TL_REDUCED_TICK_MS : 0, Math.round(TL_TICK_MS / (Number(speed) || 1)));

/** The reason text of a view that is not available */
export function tlUnavailableText(v) {
  if (!v) return "";
  if (v.reason === "invalid_ip") return TL_TEXT.invalid;
  if (v.reason === "no_ips") return TL_TEXT.noIps;
  return TL_TEXT.empty;
}

/** "Time lapse of <ip>: N buckets of <step>, R requests, B blocked; the table lists every bucket." */
export function tlAriaLabel(v) {
  const b = v.buckets;
  let req = 0, blk = 0;
  for (let i = 0; i < v.nb; i++) { req += b.requests[i]; blk += b.blocked[i]; }
  const ge = v.lower_bound ? "at least " : "";
  return `Time lapse of ${v.ip}: ${fmtNum(v.nb)} ${v.nb === 1 ? "bucket" : "buckets"} of ${stepText(v.step)}, ${ge}${fmtNum(req)} requests, ${ge}${fmtNum(blk)} blocked; the table lists every bucket.`;
}

const sortRows = (rows, { key, dir }) => {
  const sign = dir === "desc" ? -1 : 1;
  const val = (r) => (key === "time" ? r.t : r[key]);
  return [...rows].sort((a, b) => {
    const x = val(a), y = val(b);
    const c = typeof x === "number" && typeof y === "number" ? x - y : String(x ?? "").localeCompare(String(y ?? ""));
    return c ? sign * c : a.t - b.t;
  });
};

/** The time lapse of one address: controls, chart or table, playback, events and notes. */
export function TimelapseBody({ ip, compact = false }) {
  const { api, run, theme } = useContext(Ctx);
  const addr = strictIp(String(ip ?? ""));
  const [step, setStep] = useState(null);
  const [view, setView] = useState(() => (forcedColors() ? "table" : "chart"));
  const [cursor, setCursor] = useState(null);
  const cursorRef = useRef(cursor);
  cursorRef.current = cursor;
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [mode, setMode] = useState("highlight");
  const [more, setMore] = useState(false);
  const [follow, setFollow] = useState(false);
  const [say, setSay] = useState("");
  const [sort, setSort] = useState({ key: "time", dir: "asc" });
  const can = !!run && api.can("ipTimeline");
  useEffect(() => { setStep(null); }, [addr, run?.runId]);
  const res = useAsync(() => (can && addr ? api.q("ipTimeline", { ip: addr, step }) : null), [run?.runId, addr, step, can]);
  const v = res.data && res.data.ip && addr && res.data.ip.toLowerCase() === addr.toLowerCase() ? res.data : null;
  const nb = v?.available ? v.nb : 0;
  // a new view (address, step) starts with no cursor and playback stopped
  const viewKey = v?.available ? `${v.ip}|${v.step}|${v.t0}|${v.nb}|${v.source}` : "";
  useEffect(() => { setPlaying(false); cursorRef.current = null; setCursor(null); }, [viewKey]);
  const reduced = reducedMotion();
  const wide = typeof window !== "undefined" && window.innerWidth >= 1200;
  const t = useMemo(() => themeVars(), [theme]);
  const built = useMemo(() => (v?.available ? ipTimelapseOption({ v, lanes: wide ? 8 : 4, theme: t }) : null), [v, t, wide]);
  const inst = useRef(null);
  const modeRef = useRef(mode);
  modeRef.current = mode;
  const applyCursor = useCallback((i) => {
    const c = inst.current;
    if (!c || !nb) return;
    c.setOption({ series: [{ id: "cursor", markArea: tlCursorArea(i, nb, modeRef.current, t) }] }, { lazyUpdate: true });
  }, [nb, t]);
  const onReady = useCallback((c) => { inst.current = c; if (c) applyCursor(cursorRef.current); }, [applyCursor]);
  useEffect(() => { applyCursor(cursor); }, [cursor, mode, applyCursor]);

  // playback: one tick per bucket; stops at the end, when the page is hidden and on unmount
  const ms = tickMs(speed, reduced);
  useEffect(() => {
    if (!playing || !nb) return undefined;
    const id = setInterval(() => {
      setCursor((c) => {
        const n = c === null ? 0 : c + 1;
        if (n >= nb - 1) { setPlaying(false); return nb - 1; }
        return n;
      });
    }, ms);
    const onVis = () => { if (document.visibilityState === "hidden") setPlaying(false); };
    document.addEventListener("visibilitychange", onVis);
    return () => { clearInterval(id); document.removeEventListener("visibilitychange", onVis); };
  }, [playing, ms, nb]);

  const rows = useMemo(() => (v?.available ? tableRows(v) : []), [v]);
  const sorted = useMemo(() => sortRows(rows, sort), [rows, sort]);
  const tableWrap = useRef(null);
  useEffect(() => {
    if (!follow || cursor === null || view !== "table") return;
    const k = sorted.findIndex((r) => r.i === cursor);
    const sc = tableWrap.current?.querySelector(".wp-vt");
    if (k >= 0 && sc) sc.scrollTop = Math.max(0, k * 30 - 60);
  }, [cursor, follow, view, sorted]);

  if (!addr) return <div class="wp-muted" data-testid="tl-invalid">{TL_TEXT.invalid}</div>;
  if (!can) return <div class="wp-muted">The time lapse is not available for this run.</div>;
  if (res.error) return <div class="wp-banner error" role="alert">{res.error.message || String(res.error)}</div>;
  if (!v) return <div class="wp-muted">Loading{"\u2026"}</div>;
  if (!v.available) return <div class="wp-muted" data-testid="tl-empty">{tlUnavailableText(v)}</div>;

  const stepTo = (i) => {
    const n = Math.max(0, Math.min(nb - 1, i));
    setPlaying(false);
    cursorRef.current = n;
    setCursor(n);
    setSay(cursorText(v, n));
  };
  const togglePlay = () => {
    if (playing) { setPlaying(false); if (cursor !== null) setSay(`Paused at ${cursorText(v, cursor)}`); return; }
    if (cursor === null || cursor >= nb - 1) setCursor(0);
    setSay("");
    setPlaying(true);
  };
  const b = v.buckets;
  let req = 0, blk = 0;
  for (let i = 0; i < nb; i++) { req += b.requests[i]; blk += b.blocked[i]; }
  const ge = v.lower_bound ? "\u2265" : "";
  const cols = TL_TABLE_COLS.filter(([, , d]) => d || more).map(([key, label]) => ({
    key, label: key === "requests" && v.lower_bound ? "Requests (\u2265)" : label,
    width: key === "time" ? 168 : key === "class" ? 300 : key === "notes" ? 260 : key === "waf" ? 150 : key === "outcome" ? 96 : key === "s2xx" ? 176 : ["active", "started", "new_resources"].includes(key) ? 140 : key === "s_none" ? 100 : 86,
    num: !["time", "class", "outcome", "notes", "waf"].includes(key), grow: key === "notes",
    render: key === "requests" ? (r) => r.requestsText : ["blocked", "s2xx", "s3xx", "s4xx", "s5xx", "s_none", "active", "started", "new_resources"].includes(key) ? (r) => fmtNum(r[key]) : undefined,
  }));
  const csv = () => download(csvName(run.runId, v.ip), toCsv(v), "text/csv");
  const markers = v.markers || [];
  const autoLabel = `Auto (${stepText(v.base_step)})`;
  const tableH = Math.max(160, Math.min(360, (typeof window !== "undefined" ? window.innerHeight : 800) - 220));
  return (
    <div class={`wp-tl${compact ? " compact" : ""}`} data-testid="timelapse" data-source={v.source} data-step={v.step} data-tick-ms={ms} data-animation="false">
      <p class="wp-small wp-muted wp-tl-sub">{TL_TEXT.subtitle(v.ip, v.step)}</p>
      <p class="wp-small wp-tl-sum" data-testid="tl-summary">{ge}{fmtNum(req)} requests in {fmtNum(v.sessions.total)} {v.sessions.total === 1 ? "session" : "sessions"} {"\u00b7"} {ge}{fmtNum(blk)} blocked{v.thin?.requests ? ` \u00b7 ${fmtNum(v.thin.requests)} in thin sessions` : ""} {"\u00b7"} {fmtTime(v.t0)} {"\u2192"} {fmtTime(v.t0 + nb * v.step)}</p>
      <div class="wp-row wp-tl-controls">
        <Seg label="Time lapse view" value={view} options={[["chart", "Chart"], ["table", "Table"]]} onChange={setView} />
        <label class="wp-check">{TL_TEXT.bucketSize}{" "}
          <select class="wp-input" data-testid="tl-step" value={step === null ? "" : String(step)} onChange={(e) => setStep(e.target.value === "" ? null : Number(e.target.value))}>
            <option value="">{autoLabel}</option>
            {v.steps.filter((s) => s !== v.base_step).map((s) => <option key={s} value={String(s)}>{stepText(s)}</option>)}
          </select></label>
        {view === "table" && <button class="wp-btn sm" type="button" aria-pressed={more ? "true" : "false"} onClick={() => setMore(!more)}>Columns{more ? ": all" : ""}</button>}
        <button class="wp-btn sm" type="button" data-testid="tl-csv" onClick={csv}>Download CSV</button>
      </div>
      <div class="wp-row wp-tl-play" role="group" aria-label="Playback">
        <button class="wp-btn sm" type="button" aria-label="Step back" title="Step back" onClick={() => stepTo((cursorRef.current ?? 1) - 1)}>{"\u25c0"}</button>
        <button class="wp-btn sm primary" type="button" data-testid="tl-play" aria-pressed={playing ? "true" : "false"} onClick={togglePlay}>{playing ? "Pause" : "Play"}</button>
        <button class="wp-btn sm" type="button" aria-label="Step forward" title="Step forward" onClick={() => stepTo(cursorRef.current === null ? 0 : cursorRef.current + 1)}>{"\u25b6"}</button>
        <input class="wp-tl-range" type="range" min="0" max={String(Math.max(0, nb - 1))} step="1" value={String(cursor ?? 0)} data-testid="tl-scrubber"
          aria-label="Time lapse position" aria-valuetext={cursor === null ? "No bucket selected" : cursorText(v, cursor)}
          onInput={(e) => { setPlaying(false); setCursor(Number(e.target.value)); }} onChange={(e) => setSay(cursorText(v, Number(e.target.value)))} />
        <label class="wp-check">Speed{" "}
          <select class="wp-input" value={String(speed)} onChange={(e) => setSpeed(Number(e.target.value))}>
            {TL_SPEEDS.map((s) => <option key={s} value={String(s)}>{s}{"\u00d7"}</option>)}
          </select></label>
        <Seg label="Playback mode" value={mode} options={[["highlight", "Highlight"], ["build", "Build up"]]} onChange={setMode} />
        {view === "table" && <label class="wp-check"><input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /> Follow in table</label>}
      </div>
      <p class="wp-small wp-tl-cursor" data-testid="tl-cursor">{cursor === null ? "\u00a0" : cursorText(v, cursor)}</p>
      <div class="wp-sr" role="status" aria-live="polite" data-testid="tl-live">{say}</div>
      {view === "chart" ? <>
        <Chart option={built.option} height={built.height} label={tlAriaLabel(v)} onReady={onReady} testId="tl-chart" />
        <div class="wp-legend wp-tl-legend" data-testid="tl-legend">
          <span class="k">{TL_TEXT.lanes}: sessions from start to end in lanes High, Medium, Low, None</span>
          <span class="k">Outcome: {TL_OUTCOME_GLYPH.attempted} attempted, {TL_OUTCOME_GLYPH.indicated} indicated, {TL_OUTCOME_GLYPH.confirmed} confirmed</span>
          <span class="k">Events: {"\u25b2"} address, {"\u25c6"} campaign, {"\u25a0"} ES; dashed line first malicious request, solid line first WAF block</span>
          {v.resources?.source === "assets" && v.resources.total > 0 && <span class="k">Azure resource lanes: {fmtNum(built.lanesShown)} of {fmtNum(v.resources.total)}</span>}
        </div>
      </> : <div ref={tableWrap}>
        <VirtualTable rows={sorted} columns={cols} rowKey={(r) => r.i} currentKey={cursor} sort={sort} onSort={setSort} height={tableH} label={`Time lapse buckets of ${v.ip}`}
          onRowClick={(r) => stepTo(r.i)} />
        <p class="wp-small wp-muted" style={{ margin: "4px 0 0" }}>{fmtNum(rows.length)} of {fmtNum(nb)} buckets have activity. {TL_TEXT.outcomeFoot}</p>
      </div>}
      {markers.length > 0 && <details class="wp-details wp-tl-events" data-testid="tl-events"><summary>Events ({fmtNum(markers.length)}{v.markers_total > markers.length ? ` of ${fmtNum(v.markers_total)}` : ""})</summary>
        <ul class="wp-small">{markers.map((m, k) => <li key={k}><span class="wp-mono">{fmtTime(m.t)}</span> {m.label}{m.detail ? <span class="wp-muted"> {"\u2014"} {m.detail}</span> : null}</li>)}</ul></details>}
      <ul class="wp-small wp-muted wp-tl-notes" data-testid="tl-notes">{(v.notes || []).map((n) => <li key={n}>{n}</li>)}</ul>
    </div>
  );
}

/** The Investigate card: the address of an ip search, or a choice among the listed addresses of a range. */
export function IpTimelapse({ r = null, ip = null }) {
  const { api, run } = useContext(Ctx);
  const single = ip || (r?.cidrs?.length === 1 && /\/(32|128)$/.test(r.cidrs[0]) ? r.cidrs[0].slice(0, r.cidrs[0].lastIndexOf("/")) : null);
  const addrs = !single && r?.kind === "cidr" ? [...new Set((r.entities || []).filter((e) => e.kind === "ip" && e.entity.startsWith("ip:"))
    .map((e) => e.entity.slice(3).split("|", 1)[0]))] : [];
  const key = `${run?.runId}|${addrs.join(",")}`;
  const listed = useAsync(() => (addrs.length && api.can("ipRows") ? api.q("ipRows", { ips: addrs }).then((x) => ({ ...x, key })) : null), [key]);
  const rows = listed.data?.key === key ? (listed.data.rows || []) : [];
  const choices = rows.slice(0, 50).map((x) => x.ip);
  const [pick, setPick] = useState(null);
  useEffect(() => { setPick(null); }, [key]);
  if (!run || !api.can("ipTimeline")) return null;
  if (!single && !addrs.length) return null;
  const cur = single || pick || choices[0] || null;
  return (
    <Card title={TL_TEXT.title} id="ip-timelapse">
      {!single && <div class="wp-row" style={{ marginBottom: "8px" }}>
        {choices.length ? <label class="wp-check">Address{" "}
          <select class="wp-input wp-mono" data-testid="tl-address" value={cur || ""} onChange={(e) => setPick(e.target.value)}>
            {choices.map((a) => <option key={a} value={a}>{a}</option>)}</select>
          <span class="wp-small wp-muted"> {fmtNum(choices.length)} of {fmtNum(rows.length)} listed addresses in the range</span></label>
          : <span class="wp-muted">{listed.data ? "No listed address in this range." : "Loading\u2026"}</span>}
      </div>}
      {cur && <TimelapseBody ip={cur} key={cur} />}
    </Card>
  );
}

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
/** The elements of a box that take Tab focus, in order (visible ones only) */
export const focusablesOf = (el) => (el ? [...el.querySelectorAll(FOCUSABLE)].filter((x) => x.getClientRects().length > 0) : []);
/** The next focus of a Tab press inside a trap: wraps from the last to the first and back; null to let it be */
export function trapNext(list, active, back) {
  if (!list.length) return null;
  const i = list.indexOf(active);
  if (i < 0) return back ? list[list.length - 1] : list[0];
  if (back && i === 0) return list[list.length - 1];
  if (!back && i === list.length - 1) return list[0];
  return null;
}

/**
 * The time lapse drawer (Threat IPs, Graph): a modal dialog with its own focus trap. Esc and the
 * close button close it; focus goes back to the opener (else the main panel). A right drawer of
 * 720 px from 900 px of width, a full-width sheet below.
 */
export function IpDrawer({ ip, onClose, opener = null }) {
  const box = useRef(null);
  const closeBtn = useRef(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const back = opener && opener.isConnected ? opener : null;
    closeBtn.current?.focus();
    const onKey = (e) => {
      if (e.key === "Escape") {
        // a select's own list closes first; the drawer only on a plain Esc
        e.preventDefault(); e.stopPropagation();
        closeRef.current?.();
        return;
      }
      if (e.key !== "Tab") return;
      const nx = trapNext(focusablesOf(box.current), document.activeElement, e.shiftKey);
      if (nx) { e.preventDefault(); nx.focus(); }
    };
    // keep focus inside: a click on the page behind lands on the backdrop
    const onFocus = (e) => { if (box.current && !box.current.contains(e.target)) closeBtn.current?.focus(); };
    document.addEventListener("keydown", onKey, true);
    document.addEventListener("focusin", onFocus);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      document.removeEventListener("focusin", onFocus);
      const to = back && back.isConnected ? back : document.getElementById("wp-panel");
      to?.focus?.({ preventScroll: true });
    };
  }, [ip]);
  return (
    <div class="wp-drawer-wrap" data-testid="ip-drawer-wrap">
      <div class="wp-drawer-backdrop" aria-hidden="true" onClick={() => onClose()} />
      <div class="wp-drawer" role="dialog" aria-modal="true" aria-labelledby="wp-drawer-title" ref={box} data-testid="ip-drawer">
        <div class="wp-card-head wp-drawer-head">
          <h2 id="wp-drawer-title">{TL_TEXT.title} <span class="wp-mono">{ip}</span></h2>
          <button class="wp-iconbtn" type="button" ref={closeBtn} aria-label="Close the time lapse" data-testid="ip-drawer-close" onClick={() => onClose()}>{"\u2715"}</button>
        </div>
        <TimelapseBody ip={ip} compact key={ip} />
      </div>
    </div>
  );
}
