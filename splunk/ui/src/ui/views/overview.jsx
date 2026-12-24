// Overview (DESIGN.md 13.1): tiles, the nn_score histogram with the outlier threshold, the
// timeline, top entities by risk, the entity × signal heatmap and source coverage.
import { useContext, useMemo } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Tile, useAsync, ErrorNote } from "../components/basic.jsx";
import { Chart, histogramOption, timelineOption, rankedBarsOption, heatmapOption } from "../charts.jsx";
import { fmtNum } from "../format.js";
import { TABLES, sourceLabel, SOURCE_NOTE } from "../labels.js";

export function OverviewView() {
  const { api, run, setTab, openSession, theme, setFocus } = useContext(Ctx);
  const ov = useAsync(() => (run && api.can("overview") ? api.q("overview") : null), [run?.runId]);
  const o = ov.data;
  const opts = useMemo(() => (o ? {
    hist: histogramOption({ hist: o.hist, thresholds: o.thresholds }),
    timeline: timelineOption({ timeline: o.timeline, thresholds: o.thresholds }),
    top: rankedBarsOption({ items: o.topEntities.map((e) => ({ label: e.entity, value: e.risk, id: e.entity })), valueName: "max risk" }),
    heat: o.heatmap.entities.length ? heatmapOption(o.heatmap) : null,
  } : null), [o, theme]);
  if (!run) return <NoRun setTab={setTab} what="The overview" />;
  const filterTo = (f) => { setFocus((x) => ({ ...x, filter: f, session: null })); setTab("anomalies"); };
  const c = run.counts || {};
  const tg = !!run.target;     // a targeted run evaluates no clusters, emerging or vanished (22.6)
  const NA = "n/a";
  return (
    <div>
      <div class="wp-tiles" data-testid="tiles">
        <Tile label="Sessions" value={fmtNum(run.sessions)} note={`${fmtNum(run.requests)} requests`} />
        <Tile label="Anomalies" value={fmtNum(run.anomalies)} note={`outlier ${fmtNum(c.OUTLIER)} \u00b7 cluster ${tg ? "n/a" : fmtNum(c.CLUSTER)} \u00b7 pattern ${fmtNum(c.PATTERN)} \u00b7 campaign ${fmtNum(c.CAMPAIGN)}`} onClick={() => filterTo({})} />
        <Tile label="Likely malicious" value={fmtNum(run.verdicts?.likely_malicious)} note={`${fmtNum(run.verdicts?.suspicious)} suspicious`} onClick={() => filterTo({ verdict: "likely_malicious" })} />
        {tg ? <Tile label="Clusters" value={NA} note="not evaluated (targeted run)" />
          : <Tile label="Clusters" value={fmtNum(run.clusters)} note="near-identical sessions across clients" onClick={() => filterTo({ type: "CLUSTER" })} />}
        <Tile label="Campaigns" value={fmtNum(run.campaigns?.total)} note={`${fmtNum(run.campaigns?.new)} new \u00b7 ${fmtNum(run.campaigns?.agentic)} adaptive \u00b7 ${fmtNum(run.campaigns?.full_chain)} full chain${run.campaigns?.full_chain_inferred ? ` (${fmtNum(run.campaigns.full_chain_inferred)} web-inferred)` : ""}`} onClick={() => setTab("campaigns")} />
        {tg ? <Tile label="Emerging archetypes" value={NA} note="not evaluated (targeted run)" />
          : <Tile label="Emerging archetypes" value={fmtNum(run.emerging)} note={`${fmtNum(run.vanished)} vanished`} onClick={() => setTab("patterns")} />}
      </div>
      <ErrorNote error={ov.error} />
      {!api.can("overview") && <div class="wp-banner info">The browser engine does not serve the overview charts for this run yet.</div>}
      {opts && <div class="wp-grid cols-2">
        <Card title="Similarity to the baseline" sub="Each session's nearest-neighbour similarity to the baseline (log scale). Sessions left of the OUTLIER line are unlike anything seen before.">
          <Chart option={opts.hist} label="Histogram of nearest-neighbour similarity" />
        </Card>
        <Card title="Sessions over time" sub="Session start against similarity, coloured by the triage verdict. Click a point to open it.">
          <Chart option={opts.timeline} label="Sessions over time" onClick={(p) => { const i = p.value?.[2]; if (i !== undefined) openSession(o.timeline.sid[i]); }} />
        </Card>
        <Card title="Top entities by risk" sub="The highest heuristic risk among each entity's anomalies.">
          <Chart option={opts.top} height={Math.max(160, 24 * o.topEntities.length + 40)} label="Top entities by risk" onClick={(p) => filterTo({ text: p.name })} />
        </Card>
        <Card title="Signals by entity" sub="How many of each entity's anomalous sessions raised each signal.">
          {opts.heat ? <Chart option={opts.heat} height={360} label="Entity by signal heatmap" /> : <div class="wp-muted">No anomalies.</div>}
        </Card>
      </div>}
      {o && <Card title="Source coverage" sub="Records the run parsed per source. A source with none is not connected; the README says what each adds." style={{ marginTop: "14px" }}>
        <div class="wp-row" data-testid="coverage">
          {[...TABLES.web_sources, ...TABLES.extra_sources].map((s) => (
            <span key={s} class={`wp-pill ${o.sources[s] ? "ok" : "warn"}`} title={SOURCE_NOTE[s]}>
              {sourceLabel(s)} <b>{o.sources[s] ? fmtNum(o.sources[s]) : "not connected"}</b>
            </span>))}
        </div>
      </Card>}
    </div>
  );
}
