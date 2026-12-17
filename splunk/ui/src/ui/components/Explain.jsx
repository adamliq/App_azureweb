// A pattern's evidence for one session: because / against / missing (DESIGN.md 13.2, 13.3).
import { FamilyTag } from "./basic.jsx";
import { fmtScore } from "../format.js";
import { patternInfo } from "../labels.js";

export function PatternEvidence({ m }) {
  const p = patternInfo(m.id);
  return (
    <details class="wp-details" style={{ borderTop: "1px solid var(--border)", padding: "4px 0" }} open={m.confidence === "high"}>
      <summary>
        <b>{m.name || p.name}</b> <FamilyTag family={m.family || p.family} /> score {fmtScore(m.score)}
        {m.confidence ? ` \u00b7 ${m.confidence}` : ""}{m.matched === false ? " \u00b7 not matched" : ""}
      </summary>
      <div class="wp-small" style={{ display: "grid", gridTemplateColumns: "80px 1fr", gap: "2px 10px", margin: "4px 0 6px" }}>
        <span class="wp-muted">Because</span><span>{m.because?.length ? m.because.join("; ") : "\u2013"}</span>
        <span class="wp-muted">Against</span><span>{m.against?.length ? m.against.join("; ") : "\u2013"}</span>
        <span class="wp-muted">Missing</span><span>{m.missing?.length ? m.missing.join("; ") : "\u2013"}</span>
        {(m.rule !== undefined || m.proto !== undefined) && <><span class="wp-muted">Scores</span><span>rule {fmtScore(m.rule)}, prototype {fmtScore(m.proto)}, margin {fmtScore(m.margin)}, coverage {m.coverage ?? "\u2013"}</span></>}
        {(m.mitre || p.mitre)?.length > 0 && <><span class="wp-muted">ATT&CK</span><span>{(m.mitre || p.mitre).join("; ")}</span></>}
        {(m.catalogue || p.catalogue)?.length > 0 && <><span class="wp-muted">Catalogue</span><span>{(m.catalogue || p.catalogue).join(", ")}</span></>}
      </div>
    </details>
  );
}

/** Every library pattern for a session (the `explain` query), matched ones first. */
export function ExplainList({ items }) {
  if (!items) return null;
  const matched = items.filter((x) => x.matched !== false);
  const rest = items.filter((x) => x.matched === false);
  return (
    <div>
      {matched.map((m) => <PatternEvidence key={m.id} m={m} />)}
      {rest.length > 0 && <div class="wp-small wp-muted" style={{ marginTop: "6px" }}>
        Not matched: {rest.map((x) => x.name || patternInfo(x.id).name).join(", ")}.
        {rest.every((x) => !x.because?.length) && " (An imported report lists only the patterns that matched; the browser engine scores every pattern.)"}
      </div>}
    </div>
  );
}
