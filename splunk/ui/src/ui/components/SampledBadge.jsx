// 0.1.8 (design 8.1): the "Sampled 2.0 %" pill of a sampled baseline. Always visible while the
// open run (or, without one, the baseline in use) was built from a time-block sample, and never
// dismissible. The pill is a button: it opens a small non-modal popover with what the sample
// holds (Escape or a second click closes it; focus goes back to the pill).
import { useEffect, useRef, useState } from "preact/hooks";
import { badgeText, popoverText } from "../model/sampled.js";

let seq = 0;

export function SampledBadge({ sampling, where = "header", testid = "baseline-sampled" }) {
  const [open, setOpen] = useState(false);
  const [id] = useState(() => `wp-sampled-${++seq}`);
  const btn = useRef(null);
  const root = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const away = (e) => { if (root.current && !root.current.contains(e.target)) setOpen(false); };
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  }, [open]);
  if (!sampling) return null;
  const lines = popoverText(sampling);
  const text = badgeText(sampling);
  return (
    <span class={`wp-sampled ${where}`} ref={root} data-testid={testid} data-bp={String(sampling.fraction_bp)}
      onKeyDown={(e) => { if (e.key === "Escape" && open) { e.stopPropagation(); setOpen(false); btn.current?.focus(); } }}>
      <button class="wp-pill warn wp-sampled-pill" type="button" ref={btn} aria-expanded={open ? "true" : "false"} aria-controls={id}
        aria-label={`Baseline ${text.toLowerCase()} (a time-block sample); show what it holds`} onClick={() => setOpen(!open)}>
        {text}</button>
      {open && <span class="wp-sampled-pop" id={id} role="note" data-testid={`${testid}-pop`}>
        {lines.map((l, i) => <span key={i} class="ln">{l}</span>)}
      </span>}
    </span>
  );
}
