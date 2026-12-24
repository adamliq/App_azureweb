// Patterns (DESIGN.md 13.3): the pattern library with counts and per-session evidence, the
// archetype map (render worker), emerging / vanished / drift, and motifs.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx, NoRun } from "../app.jsx";
import { Card, Seg, FamilyTag, Sparkline, useAsync, ErrorNote, Empty } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { ScatterMap } from "../components/ScatterMap.jsx";
import { ExplainList } from "../components/Explain.jsx";
import { PALETTE } from "../charts.jsx";
import { fmtNum, fmtScore, fmtTime } from "../format.js";
import { patternLabel } from "../labels.js";
import { VIEW_CAPS } from "../model/report.js";

const LIB_COLUMNS = (open) => [
  { key: "name", label: "Pattern", width: 250, title: (r) => r.name, render: (r) => <button class="wp-link" type="button" onClick={(e) => { e.stopPropagation(); open(r.id); }}>{r.name}</button> },
  { key: "family", label: "Family", width: 70, render: (r) => <FamilyTag family={r.family} /> },
  { key: "sessions", label: "Sessions", width: 76, num: true, render: (r) => fmtNum(r.sessions) },
  { key: "entities", label: "Entities", width: 70, num: true, render: (r) => fmtNum(r.entities) },
  { key: "anomalies", label: "Anomalies", width: 82, num: true, render: (r) => fmtNum(r.anomalies) },
  { key: "mitre", label: "ATT&CK", width: 230, title: (r) => r.mitre.join("\n"), render: (r) => <span>{r.mitre.map((m) => m.split(" ")[0]).join(", ")}</span> },
  { key: "catalogue", label: "Catalogue", width: 220, grow: true, render: (r) => r.catalogue.join(", ") },
];

function hexRgb(h) { return [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)); }

/** Colours, sizes and flags of the map's points; archetype centres at their members' medians. */
export function mapPoints({ x, y, archetype, anomaly, emerging, sid }, theme) {
  const n = x.length;
  const pop = new Map();
  for (const a of archetype) if (a) pop.set(a, (pop.get(a) || 0) + 1);
  const top = [...pop.entries()].sort((p, q) => q[1] - p[1] || (p[0] < q[0] ? -1 : 1)).slice(0, 12).map(([a]) => a);
  const slot = new Map(top.map((a, i) => [a, i]));
  const grey = theme === "dark" ? [90, 90, 90] : [185, 185, 185], light = theme === "dark" ? [60, 60, 60] : [222, 222, 222];
  const rgba = new Uint8Array(4 * n), size = new Float32Array(n), flags = new Uint8Array(n);
  const members = new Map();
  for (let i = 0; i < n; i++) {
    const a = archetype[i];
    const c = a === null || a === undefined ? light : slot.has(a) ? hexRgb(PALETTE[slot.get(a)]) : grey;
    rgba.set([...c, 255], 4 * i);
    size[i] = anomaly[i] ? 8 : 5;
    flags[i] = (anomaly[i] ? 1 : 0) | (a && emerging.has(a) ? 2 : 0);
    if (a) { if (!members.has(a)) members.set(a, []); members.get(a).push(i); }
  }
  const med = (v) => { const s = [...v].sort((p, q) => p - q); return s.length ? s[s.length >> 1] : 0; };
  const centres = top.map((a) => { const m = members.get(a); return { id: a, x: med(m.map((i) => x[i])), y: med(m.map((i) => y[i])) }; });
  return { x, y, rgba, size, flags, sid, label: Array.from(archetype, (a) => a || "unassigned"), centres, legend: top.map((a, i) => [a, PALETTE[i], pop.get(a)]) };
}

function ArchetypeMap() {
  const { api, run, runOp, render, env, theme, openSession, toast } = useContext(Ctx);
  const [method, setMethod] = useState("pca");
  const [data, setData] = useState(null);
  const [picked, setPicked] = useState(null);
  const canEngine = api.can("embeddingMap") && !api.model;
  const canReport = api.can("vectors");
  const compute = async (m = method) => {
    try {
      const d = await runOp("embeddingMap", async () => {
        if (canEngine) {
          // at most VIEW_CAPS.mapPoints points (S6): every anomaly, then a stable sample
          const r = await api.q("embeddingMap", { method: m, maxPoints: VIEW_CAPS.mapPoints });
          return { x: r.x, y: r.y, sid: r.ids || r.sid, archetype: r.archetype || r.archetypes, anomaly: r.anomaly || new Uint8Array(r.x.length), emerging: new Set(r.emerging || []),
            total: Number(r.total) || r.x.length };
        }
        const v = await api.q("vectors", { maxPoints: VIEW_CAPS.mapPoints });
        if (!v.n) return null;
        const p = await render.op("pca", { rowptr: v.rowptr, cols: v.cols, vals: v.vals, dim: v.dim });
        return { x: p.x, y: p.y, sid: v.sid, archetype: v.archetype, anomaly: v.anomaly, emerging: v.emerging, total: Number(v.total) || v.n };
      });
      setData(d);
    } catch { /* toast shown */ }
  };
  useEffect(() => { if (canEngine || canReport) compute(); }, [run?.runId]);
  const pts = useMemo(() => (data ? mapPoints(data, theme) : null), [data, theme]);
  if (!canEngine && !canReport) return <div class="wp-muted">This run has no session vectors to project.</div>;
  return (
    <div>
      <div class="wp-row" style={{ marginBottom: "6px" }}>
        <Seg value={method} label="Projection" options={canEngine ? [["pca", "PCA"], ["umap", "UMAP"]] : [["pca", "PCA"]]} onChange={(m) => { setMethod(m); compute(m); }} />
        {!canEngine && <span class="wp-small wp-muted">PCA of the report's session vectors, computed in the render worker. UMAP needs the browser engine.</span>}
      </div>
      {data && data.total > data.x.length && <p class="wp-small" data-testid="map-capped">{fmtNum(data.x.length)} of {fmtNum(data.total)} sessions shown: every anomaly, and a stable sample of the others (the map draws at most {fmtNum(VIEW_CAPS.mapPoints)} points in this tab).</p>}
      {data === null ? <div class="wp-empty">Projecting{"\u2026"}</div> : (
        <ScatterMap base={env.staticBase} points={pts} centres={pts.centres} theme={theme}
          onPick={(i) => setPicked([i])} onLasso={(idx) => { setPicked(Array.from(idx)); if (!idx.length) toast("No sessions inside the lasso", "info"); }} />)}
      {pts && <div class="wp-legend" style={{ marginTop: "6px" }}>
        {pts.legend.map(([a, c, n]) => <span class="k" key={a}><span class="sw" style={{ background: c }} />{a} ({fmtNum(n)})</span>)}
        <span class="k"><span class="sw" style={{ background: "var(--baseline-pt)" }} />other archetypes</span>
        <span class="k"><span class="sw" style={{ border: "2px solid var(--text-primary)" }} />anomaly (contrasting outline)</span>
        <span class="k"><span class="sw" style={{ background: "var(--text-secondary)", boxShadow: "0 0 0 4px color-mix(in srgb, var(--text-secondary) 30%, transparent)" }} />emerging (halo in the archetype colour)</span>
        <span class="k">Centres: {method === "pca" ? "the median of each archetype's members in the projection" : "the median of members (UMAP has no basis to project centres with)"}</span>
      </div>}
      {picked && picked.length > 0 && <div style={{ marginTop: "8px" }}>
        <div class="wp-small"><b>{fmtNum(picked.length)} selected</b></div>
        <VirtualTable rows={picked.slice(0, 100000).map((i) => ({ session_id: pts.sid[i], archetype: pts.label[i], anomaly: data.anomaly[i] }))}
          height={Math.min(240, 30 * (Math.min(picked.length, 7) + 1) + 2)} onRowClick={(r) => openSession(r.session_id)} label="Selected sessions"
          columns={[{ key: "session_id", label: "Session", width: 360, render: (r) => <span class="wp-mono">{r.session_id}</span> },
            { key: "archetype", label: "Archetype", width: 100 }, { key: "anomaly", label: "Anomaly", width: 80, render: (r) => (r.anomaly ? "yes" : "") }]} />
      </div>}
    </div>
  );
}

function LibraryPanel({ p }) {
  const { api, run, openPattern } = useContext(Ctx);
  const [sel, setSel] = useState(null);
  const [sid, setSid] = useState(null);
  const sessions = useAsync(() => (sel ? api.q("anomalies", { filter: { scope: "all", pattern: sel }, sort: { key: "risk", dir: "desc" }, offset: 0, limit: 200 }) : null), [sel, run?.runId]);
  const explain = useAsync(() => (sid && api.can("explain") ? api.q("explain", { sessionId: sid }) : null), [sid]);
  const rows = sessions.data ? sessions.data.columns.session_id.map((s, i) => ({ session_id: s, entity: sessions.data.columns.entity[i], risk: sessions.data.columns.risk[i] })) : [];
  return (
    <div>
      <VirtualTable columns={LIB_COLUMNS(openPattern)} rows={p.library} rowKey={(r) => r.id} height={Math.min(560, 30 * (p.library.length + 1) + 2)}
        selectedKey={sel} onRowClick={(r) => { setSel(r.id); setSid(null); }} label="Pattern library" />
      <p class="wp-small wp-muted">Pattern names describe behaviour; they do not attribute AI involvement.</p>
      <p class="wp-small wp-muted">{fmtNum(p.unmatched)} anomalies matched no pattern. Library {p.library_version || "\u2013"}; layers: {(p.layers || []).join(", ") || "\u2013"}.</p>
      {sel && <div>
        <h3>{patternLabel(sel)}: matching sessions</h3>
        {rows.length ? <VirtualTable rows={rows} height={Math.min(220, 30 * (rows.length + 1) + 2)} selectedKey={sid} onRowClick={(r) => setSid(r.session_id)} label="Matching sessions"
          columns={[{ key: "session_id", label: "Session", width: 340, render: (r) => <span class="wp-mono">{r.session_id}</span> }, { key: "risk", label: "Risk", width: 60, num: true, render: (r) => (r.risk >= 0 ? r.risk : "") }]} />
          : <div class="wp-muted wp-small">No session in this run matched it.</div>}
        {sid && <><h3>Why {sid}: every pattern's evidence</h3><ErrorNote error={explain.error} /><ExplainList items={explain.data} /></>}
      </div>}
    </div>
  );
}

const NOT_EVALUATED = <div class="wp-muted" data-testid="not-evaluated">Not evaluated in a targeted run: it needs the whole live population.</div>;

function ArchetypeTables({ p }) {
  const { setFocus, setTab, run } = useContext(Ctx);
  const tg = !!run?.target;
  const arch = new Map(p.archetypes.map((a) => [a.id, a]));
  const days = (id) => arch.get(id)?.days || [];
  const toSessions = (sessions) => { if (sessions?.[0]) { setFocus((f) => ({ ...f, session: sessions[0] })); setTab("anomalies"); } };
  return (
    <div class="wp-grid cols-2">
      <Card title={tg ? "Emerging" : `Emerging (${p.emerging.length})`} sub="New or rare behaviour groups in this run.">
        {tg ? NOT_EVALUATED : <div class="wp-table-wrap"><table class="wp-table"><thead><tr><th>Group</th><th>Kind</th><th>Label</th><th class="num">Sessions</th><th class="num">Keys</th><th>Top pattern</th><th>Trend</th></tr></thead>
          <tbody>{p.emerging.map((e) => <tr key={e.id} class="clickable" onClick={() => toSessions(e.sessions_sample)}>
            <td class="wp-mono wp-id">{e.id}</td><td>{e.kind}</td><td class="wp-small" title={(e.label || []).join("\n")}>{(e.label || []).slice(0, 3).join(" ")}</td>
            <td class="num">{fmtNum(e.sessions)}</td><td class="num">{fmtNum(e.cluster_keys)}</td><td>{e.top_pattern ? patternLabel(e.top_pattern) : "\u2013"}</td>
            <td><Sparkline values={days(e.id)} title={`${e.id} sessions per day`} /></td></tr>)}</tbody></table></div>}
      </Card>
      <Card title={tg ? "Vanished" : `Vanished (${p.vanished.length})`} sub="Baseline archetypes absent from this run.">
        {tg ? NOT_EVALUATED : <div class="wp-table-wrap"><table class="wp-table"><thead><tr><th>Archetype</th><th>Label</th><th class="num">Expected</th><th class="num">Observed</th><th>Sample entities</th><th>Trend</th></tr></thead>
          <tbody>{p.vanished.map((v) => <tr key={v.id}><td class="wp-mono wp-id">{v.id}</td><td class="wp-small">{(v.label || []).slice(0, 3).join(" ")}</td>
            <td class="num">{fmtNum(v.expected, 1)}</td><td class="num">{fmtNum(v.observed)}</td>
            <td class="wp-small wp-wrap" title={(v.sample_entities || []).join("\n")}><span class="wp-mono">{(v.sample_entities || []).slice(0, 2).join(", ")}{(v.sample_entities || []).length > 2 ? ` +${v.sample_entities.length - 2}` : ""}</span></td>
            <td><Sparkline values={days(v.id)} /></td></tr>)}</tbody></table></div>}
      </Card>
      <Card title="Drift" sub={tg ? "How this run's archetype mix differs from the baseline's." : p.drift ? `Jensen-Shannon divergence between the baseline and this run's archetype mix: ${fmtScore(p.drift.jsd)}.` : "No drift computed."}>
        {tg ? NOT_EVALUATED : p.drift && <div class="wp-table-wrap"><table class="wp-table"><thead><tr><th>Archetype</th><th>Pattern</th><th class="num">Expected</th><th class="num">Observed</th><th class="num">z</th><th>Trend</th></tr></thead>
          <tbody>{(p.drift.top || []).map((d) => <tr key={d.id}><td class="wp-mono wp-id">{d.id}</td><td>{arch.get(d.id)?.pattern ? patternLabel(arch.get(d.id).pattern) : "\u2013"}</td>
            <td class="num">{fmtNum(d.expected, 1)}</td><td class="num">{fmtNum(d.observed)}</td><td class="num">{fmtNum(d.z, 2)}</td><td><Sparkline values={days(d.id)} /></td></tr>)}</tbody></table></div>}
      </Card>
      <Card title={`Archetypes (${p.archetypes.length})`} sub="Every archetype with its share of the baseline and of this run.">
        <VirtualTable rows={p.archetypes} rowKey={(r) => r.id} height={300} label="Archetypes" columns={[
          { key: "id", label: "Id", width: 56 }, { key: "status", label: "Status", width: 86 },
          { key: "pattern", label: "Pattern", width: 150, render: (r) => (r.pattern ? patternLabel(r.pattern) : "\u2013") },
          { key: "share_base", label: "Base", width: 60, num: true, render: (r) => fmtScore(r.share_base) },
          { key: "share_live", label: "Live", width: 60, num: true, render: (r) => fmtScore(r.share_live) },
          { key: "days", label: "Daily", width: 100, render: (r) => <Sparkline values={r.days} /> },
          { key: "label", label: "Label", width: 260, grow: true, title: (r) => (r.label || []).join("\n"), render: (r) => <span class="wp-small">{(r.label || []).slice(0, 3).join(" ")}</span> }]} />
      </Card>
    </div>
  );
}

function Motifs({ m }) {
  const { openSession, run } = useContext(Ctx);
  const cold = run?.target?.baseline === "none";      // no baseline (22.12): novelty not compared
  const cols = (novel) => [
    { key: "motif", label: "Motif", width: 200, grow: true, render: (r) => <span class="wp-mono">{r.motif}</span> },
    { key: "kind", label: "Kind", width: 60 },
    { key: "sessions", label: "Sessions", width: 80, num: true, render: (r) => fmtNum(r.sessions) },
    { key: "entities", label: "Entities", width: 72, num: true, render: (r) => fmtNum(r.entities) },
    { key: "cluster_keys", label: "Keys", width: 56, num: true, render: (r) => fmtNum(r.cluster_keys) },
    { key: "baseline", label: "Baseline", width: 78, num: true, render: (r) => (r.baseline === null ? <span class="wp-muted" title="No baseline was used">n/a</span> : fmtNum(r.baseline)) },
    ...(novel ? [{ key: "flagged", label: "Flagged", width: 72, num: true, render: (r) => fmtNum(r.flagged) }] : []),
    { key: "first_seen", label: "First seen", width: 150, render: (r) => fmtTime(r.first_seen) },
  ];
  const open = (r) => { if (r.examples?.[0]) openSession(r.examples[0]); };
  return (
    <div class="wp-grid">
      <Card title={`Shared motifs (${m.shared.length})`} sub="Request-sequence motifs that many clients share. Click one to open an example session.">
        <VirtualTable rows={m.shared} rowKey={(r) => `${r.kind}|${r.motif}`} columns={cols(false)} height={320} onRowClick={open} label="Shared motifs" />
      </Card>
      <Card title={cold ? "Novel motifs" : `Novel motifs (${m.novel.length})`} sub={cold ? "Not compared: no baseline was used (motifs and campaigns from this run only)." : "Motifs absent from the baseline."}>
        {cold ? <div class="wp-muted" data-testid="motifs-not-compared">Not compared without a baseline.</div>
          : <VirtualTable rows={m.novel} rowKey={(r) => `${r.kind}|${r.motif}`} columns={cols(true)} height={320} onRowClick={open} label="Novel motifs" />}
      </Card>
    </div>
  );
}

export function PatternsView() {
  const { api, run, setTab } = useContext(Ctx);
  const [panel, setPanel] = useState("library");
  const pat = useAsync(() => (run && api.can("patterns") ? api.q("patterns") : null), [run?.runId]);
  if (!run) return <NoRun setTab={setTab} what="The patterns view" />;
  if (!api.can("patterns")) return <Empty title="Patterns are not available">The browser engine does not serve pattern results for this run yet.</Empty>;
  const p = pat.data;
  return (
    <div>
      <div class="wp-row" style={{ marginBottom: "12px" }}>
        <Seg value={panel} label="Panel" onChange={setPanel} options={[["library", "Library"], ["map", "Archetype map"], ["emerging", "Emerging, vanished, drift"], ["motifs", "Motifs"]]} />
      </div>
      <ErrorNote error={pat.error} />
      {!p ? <div class="wp-muted">Loading{"\u2026"}</div> : <>
        {panel === "library" && <Card title={`Pattern library (${p.library.length})`} sub="Known behaviours with their ATT&CK techniques and catalogue ids, and how often each matched in this run. Select one to list its sessions, then a session to see every pattern's evidence.">
          <LibraryPanel p={p} /></Card>}
        {panel === "map" && <Card title="Archetype map" sub="Every session's vector projected to two dimensions and coloured by archetype (the twelve largest; the rest grey). Anomalies have a contrasting outline; members of emerging groups a halo in their archetype colour. Drag to pan, scroll to zoom, use the lasso to select.">
          <ArchetypeMap /></Card>}
        {panel === "emerging" && <ArchetypeTables p={p} />}
        {panel === "motifs" && <Motifs m={p.motifs} />}
      </>}
    </div>
  );
}
