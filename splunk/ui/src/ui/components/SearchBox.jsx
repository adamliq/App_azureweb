// The header search box (splunk/DESIGN.md 22.8): an IP, a CIDR range, an entity id or a text.
// "/" focuses it from anywhere but a field, Enter opens the Investigate view, Escape clears. Bad
// input gets an inline message under the box (the grammar is engine/target.js).
import { useEffect, useRef, useState } from "preact/hooks";
import { checkSearch } from "../model/lookup.js";

const isField = (el) => !!el && (el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName));

export function SearchBox({ onSearch, value = "", shortcut = true, testid = "ip-search", label = "Search an IP address, a CIDR range or an entity id", big = false }) {
  const box = useRef(null);
  const [text, setText] = useState(value);
  const [error, setError] = useState("");
  useEffect(() => { setText(value || ""); }, [value]);
  useEffect(() => {
    if (!shortcut) return undefined;
    const onKey = (e) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || isField(e.target) || isField(document.activeElement)) return;
      e.preventDefault();
      box.current?.focus();
      box.current?.select();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [shortcut]);
  const submit = () => {
    const c = checkSearch(text);
    if (!c.ok) { setError(c.message); return; }
    setError("");
    onSearch(text.trim());
  };
  return (
    <form class={`wp-search${big ? " big" : ""}`} role="search" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      <svg class="icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="7" cy="7" r="4.6" /><path d="M10.5 10.5L14 14" /></svg>
      <input ref={box} type="search" class="wp-input" value={text} placeholder="Search IP or entity" data-testid={testid}
        aria-label={label} aria-invalid={error ? "true" : "false"} aria-describedby={error ? `${testid}-err` : undefined}
        aria-keyshortcuts={shortcut ? "/" : undefined} spellcheck={false} autocomplete="off"
        onInput={(e) => { setText(e.currentTarget.value); if (error) setError(""); }}
        onKeyDown={(e) => { if (e.key === "Escape") { e.preventDefault(); setText(""); setError(""); e.currentTarget.blur(); } }} />
      {shortcut ? <kbd class="key" aria-hidden="true" title="Press / to search">/</kbd> : <button class="wp-btn sm primary" type="submit">Search</button>}
      {error && <div class="err" id={`${testid}-err`} role="alert" data-testid={`${testid}-error`}>{error}</div>}
    </form>
  );
}
