// Small shared components: panels, tiles, badges, verdicts, risk bars, segmented controls,
// sparklines, the copy button and the async hook.
import { useEffect, useState } from "preact/hooks";
import { copyText } from "../download.js";
import { TYPE_LABEL, VERDICT_LABEL, patternInfo } from "../labels.js";

export const Card = ({ title, sub, actions, children, style, id }) => (
  <section class="wp-card" style={style} id={id}>
    {(title || actions) && <div class="wp-card-head"><h2>{title}</h2>{actions && <div class="wp-row">{actions}</div>}</div>}
    {sub && <p class="sub">{sub}</p>}
    {children}
  </section>
);

export const Tile = ({ label, value, note, onClick }) => (
  <div class="wp-tile" onClick={onClick} role={onClick ? "button" : undefined} tabIndex={onClick ? 0 : undefined}
    onKeyDown={onClick ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onClick(); } } : undefined}>
    <div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}
  </div>
);

const TYPE_COLOR = { OUTLIER: "var(--series-2)", CLUSTER: "var(--series-3)", PATTERN: "var(--series-4)", CAMPAIGN: "var(--series-5)" };
export const TypeBadge = ({ type }) => (
  <span class="wp-badge" title={TYPE_LABEL[type] || type}><span class="dot" style={{ background: TYPE_COLOR[type] || "var(--baseline-pt)" }} />{type}</span>
);
const TYPE_LETTER = { OUTLIER: "O", CLUSTER: "C", PATTERN: "P", CAMPAIGN: "K" };
/** Compact form for tables: one lettered chip per type (O, C, P, K), the full names in the title. */
export const TypeChips = ({ types }) => (types?.length
  ? <span class="wp-tchips" title={types.map((t) => TYPE_LABEL[t] || t).join(", ")} aria-label={types.map((t) => TYPE_LABEL[t] || t).join(", ")}>
    {types.map((t) => <span class="wp-tchip" key={t} style={{ "--c": TYPE_COLOR[t] || "var(--baseline-pt)" }} aria-hidden="true">{TYPE_LETTER[t] || t[0]}</span>)}</span>
  : <span class="wp-muted">normal</span>);
export const TypeBadges = ({ types }) => (types?.length
  ? <span class="wp-row" style={{ gap: "4px", display: "inline-flex", flexWrap: "nowrap" }}>{types.map((t) => <TypeBadge type={t} key={t} />)}</span>
  : <span class="wp-muted">normal</span>);

const VERDICT = {
  likely_malicious: { color: "var(--critical)", icon: "M8 1l7 13H1z M8 6v4 M8 11.5v.5" },
  suspicious: { color: "var(--serious)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M8 4.5v4.5 M8 11v.5" },
  benign: { color: "var(--good)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M4.8 8.2l2.2 2.2 4.2-4.6" },
};
/** Status = icon + label + colour, never colour alone. */
export function Verdict({ verdict }) {
  if (!verdict) return <span class="wp-muted">{"\u2013"}</span>;
  const v = VERDICT[verdict] || { color: "var(--text-secondary)", icon: "" };
  return (
    <span class="wp-verdict">
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke={v.color} stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={v.icon} /></svg>
      {VERDICT_LABEL[verdict] || verdict}
    </span>
  );
}

export function Risk({ score }) {
  if (score === null || score === undefined || score < 0) return <span class="wp-muted">{"\u2013"}</span>;
  const c = score >= 7 ? "var(--critical)" : score >= 3 ? "var(--serious)" : "var(--good)";
  return <span class="wp-risk"><b style={{ minWidth: "18px", textAlign: "right" }}>{score}</b><span class="bar"><i style={{ width: `${Math.min(100, score * 10)}%`, background: c }} /></span></span>;
}

export const FamilyTag = ({ family }) => <span class={`wp-tag ${family || ""}`}>{family || "custom"}</span>;
export const PatternName = ({ id }) => { const p = patternInfo(id); return <span title={id}>{p.name}</span>; };

export const Empty = ({ title, children }) => <div class="wp-empty"><h2>{title}</h2><div>{children}</div></div>;

export function Seg({ value, options, onChange, label }) {
  return <span class="wp-seg" role="group" aria-label={label}>{options.map(([v, text]) => (
    <button type="button" key={String(v)} aria-pressed={value === v ? "true" : "false"} onClick={() => onChange(v)}>{text}</button>))}</span>;
}

export function CopyButton({ text, label = "Copy", toast, disabled = false, title, ariaLabel }) {
  return <button class="wp-btn sm" type="button" disabled={disabled} title={title} aria-label={ariaLabel} onClick={async () => {
    const ok = await copyText(typeof text === "function" ? await text() : text);
    toast?.(ok ? "Copied to clipboard" : "Copy failed: select and copy by hand", ok ? "info" : "warn");
  }}>{label}</button>;
}

/** Inline SVG sparkline of a daily series ([[day, n], ...] or numbers). */
export function Sparkline({ values, width = 90, height = 18, color = "var(--series-1)", title }) {
  const v = (values || []).map((x) => (Array.isArray(x) ? Number(x[1]) || 0 : Number(x) || 0));
  if (!v.length) return <span class="wp-muted">{"\u2013"}</span>;
  const max = Math.max(1, ...v);
  const step = v.length > 1 ? width / (v.length - 1) : 0;
  const pts = v.map((y, i) => `${(i * step).toFixed(1)},${(height - 1 - (y / max) * (height - 2)).toFixed(1)}`).join(" ");
  return (
    <svg class="wp-spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={title || "daily trend"}>
      {title && <title>{title}</title>}
      <polyline points={pts} fill="none" stroke={color} stroke-width="1.5" stroke-linejoin="round" />
      <circle cx={(v.length - 1) * step} cy={height - 1 - (v[v.length - 1] / max) * (height - 2)} r="2" fill={color} />
    </svg>
  );
}

export function useAsync(fn, deps) {
  const [state, set] = useState({ loading: true, data: null, error: null });
  useEffect(() => {
    let alive = true;
    set((s) => ({ ...s, loading: true, error: null }));
    Promise.resolve().then(fn).then((data) => alive && set({ loading: false, data, error: null }),
      (error) => alive && set({ loading: false, data: null, error }));
    return () => { alive = false; };
  }, deps);
  return state;
}

export const ErrorNote = ({ error }) => (error ? <div class="wp-banner error" role="alert">{error.message || String(error)}</div> : null);

/**
 * The small "investigate" action next to an entity id (splunk/DESIGN.md 22.8): opens the
 * Investigate view on it. In table rows it is a mouse shortcut (tabIndex -1: the row keeps the
 * single tab stop; the session panel's Investigate button is the keyboard path).
 */
export function InvestigateButton({ entity, onInvestigate, inRow = false }) {
  if (!onInvestigate || !entity) return null;
  return (
    <button class="wp-inv" type="button" title={`Investigate ${entity}`} aria-label={`Investigate ${entity}`} tabIndex={inRow ? -1 : undefined}
      data-testid="investigate" onClick={(e) => { e.stopPropagation(); onInvestigate(entity); }} onKeyDown={(e) => e.stopPropagation()}>
      <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="7" cy="7" r="4.6" /><path d="M10.5 10.5L14 14" /></svg>
    </button>
  );
}

/** An entity id in a table cell: the id (ellipsised, full text in the cell's tooltip) and the action. */
export const EntityCell = ({ entity, onInvestigate }) => (
  <span class="wp-ent"><span class="wp-mono id">{entity}</span><InvestigateButton entity={entity} onInvestigate={onInvestigate} inRow /></span>
);

/**
 * A one-row proportion bar with its legend in text: parts [{key, label, value, color, title}].
 * Identity is in the legend's words and counts, not colour alone; 2px surface gaps between parts.
 */
export function MixBar({ parts, label, unit = "" }) {
  const tot = parts.reduce((s, p) => s + (Number(p.value) || 0), 0);
  const pct = (v) => (tot ? `${((100 * v) / tot).toFixed(v && (100 * v) / tot < 1 ? 1 : 0)}%` : "0%");
  const summary = `${label}: ${parts.map((p) => `${p.label} ${Number(p.value || 0).toLocaleString("en-US")}${unit} (${pct(p.value || 0)})`).join(", ")}`;
  return (
    <div class="wp-mixwrap">
      <div class="wp-mix" role="img" aria-label={summary} title={summary}>
        {tot ? parts.filter((p) => p.value > 0).map((p) => <i key={p.key} style={{ flexGrow: p.value, background: p.color }} />) : <i class="none" style={{ flexGrow: 1 }} />}
      </div>
      <div class="wp-legend wp-mixlegend">{parts.map((p) => (
        <span class="k" key={p.key} title={p.title}><span class="sw sq" style={{ background: p.color }} />{p.label} <b>{Number(p.value || 0).toLocaleString("en-US")}{unit}</b> <span class="wp-muted">({pct(p.value || 0)})</span></span>))}
      </div>
    </div>
  );
}

/** A change against a previous value: arrow, signed number and percentage (never colour alone). */
export function Delta({ d, vs }) {
  if (!d || !d.dir) return null;
  return <span class={`wp-delta ${d.dir}`}><span aria-hidden="true">{d.arrow} </span>{d.text}{vs ? <span class="vs"> {vs}</span> : null}</span>;
}

/** Is the page in forced-colours mode (Windows high contrast)? Charts default to their table then. */
export const forcedColors = () => { try { return matchMedia("(forced-colors: active)").matches; } catch { return false; } };
/** Does the user ask for reduced motion? */
export const reducedMotion = () => { try { return matchMedia("(prefers-reduced-motion: reduce)").matches; } catch { return false; } };
