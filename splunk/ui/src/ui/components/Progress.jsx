// The job panel in the corner (DESIGN.md 8.3): stage, done / total, rate, Cancel.
import { fmtNum } from "../format.js";

export const OP_LABEL = {
  buildBaseline: "Building baseline", detect: "Analysing", tune: "Tuning thresholds", embeddingMap: "Projecting sessions",
  graph: "Laying out graph", importFiles: "Importing files", importState: "Importing state", exportState: "Exporting state",
  exportRun: "Exporting run", bench: "Benchmarking the compute rungs", importReport: "Opening report", demo: "Running the demo",
  ctxFetch: "Fetching Splunk context", ctxApply: "Applying Splunk context",
};

export function Progress({ op, onCancel }) {
  if (!op) return null;
  const pct = op.total ? Math.min(100, (100 * op.done) / op.total) : null;
  return (
    <div class="wp-progress" role="status" aria-live="polite">
      <div class="wp-row" style={{ justifyContent: "space-between" }}>
        <b>{OP_LABEL[op.name] || op.name}</b>
        {onCancel && <button class="wp-btn sm" type="button" onClick={onCancel}>Cancel</button>}
      </div>
      <div class={`track ${pct === null ? "indeterminate" : ""}`}><i style={{ width: pct === null ? "30%" : `${pct}%` }} /></div>
      <div class="wp-small wp-muted">
        {op.stage || ""}{op.total ? ` \u00b7 ${fmtNum(op.done)} / ${fmtNum(op.total)} ${op.unit || ""}` : ""}{op.rate ? ` \u00b7 ${fmtNum(op.rate)}/s` : ""}
      </div>
    </div>
  );
}
