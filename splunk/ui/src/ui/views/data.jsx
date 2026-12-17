// Data (DESIGN.md 13.6): the source, baselines (plan, build, append, export, import), analysis
// (analyse, learn, re-score, tune), jobs to resume, IR diagnostics, the vector store and runs.
// Actions the engine build does not implement yet are disabled with the reason.
import { useContext, useEffect, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync, ErrorNote } from "../components/basic.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { Chart, binsOption } from "../charts.jsx";
import { fmtNum, fmtBytes, fmtTime, fmtPct, fmtScore } from "../format.js";
import { download, readMaybeGzip } from "../download.js";
import { runDemo } from "../demo.js";

const NEEDS_ENGINE = "Needs the browser engine, which this build does not include yet.";

/** Classify a dropped file by name and first bytes: ir | report | state | config | unknown. */
export function classifyFile(name, head = "") {
  const n = name.toLowerCase();
  if (/\.wpir(\.csv)?(\.gz)?$|\.csv(\.gz)?$/.test(n)) return "ir";
  if (/\.tar(\.gz)?$|\.tgz$|state.*\.gz$/.test(n)) return "state";
  if (/config.*\.json$/.test(n)) return "config";
  if (/\.(json|jsonl)(\.gz)?$/.test(n)) return "report";
  if (head.startsWith("#wp") || head.startsWith("cat,")) return "ir";
  return "unknown";
}

function Btn({ api, method, children, onClick, primary, disabled, disabledTitle = "" }) {
  const ok = api.has(method);
  return <button class={`wp-btn${primary ? " primary" : ""}`} type="button" disabled={!ok || disabled} title={!ok ? NEEDS_ENGINE : disabled ? disabledTitle : ""} onClick={onClick}>{children}</button>;
}

// The form keeps its values while the analyst visits other tabs (the view remounts).
const KEPT = new Map();
function useKept(key, init) {
  const [v, set] = useState(() => (KEPT.has(key) ? KEPT.get(key) : init));
  return [v, (x) => { KEPT.set(key, x); set(x); }];
}

/** "2026-12-14T00:00:06Z" → "12-14 00:00" (the full value is in the cell's title). */
const shortTs = (v) => (typeof v === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(v) ? `${v.slice(5, 10)} ${v.slice(11, 16)}` : String(v ?? ""));
const isoLocal = (d) => new Date(d).toISOString().slice(0, 16);

export function DataView() {
  const { api, env, runOp, toast, setRun, setBadge, init, logs } = useContext(Ctx);
  const now = Date.now();
  const hour = 3600e3;
  const [bwin, setBwin] = useKept("bwin", { earliest: isoLocal(Math.floor(now / hour) * hour - 7 * 24 * hour), latest: isoLocal(Math.floor(now / hour) * hour - hour) });
  const [lwin, setLwin] = useKept("lwin", { earliest: isoLocal(Math.floor(now / hour) * hour - hour), latest: isoLocal(Math.floor(now / hour) * hour) });
  const [budget, setBudget] = useKept("budget", 1000000);   // PERFORMANCE.md "Sizing"
  const [name, setName] = useKept("name", "default");
  const [learn, setLearn] = useKept("learn", false);
  const [plan, setPlan] = useKept("plan", null);
  const [tune, setTune] = useKept("tune", null);
  const [over, setOver] = useState(false);
  const [tick, setTick] = useState(0);
  const runs = useAsync(() => api.runs(), [tick]);
  const diag = useAsync(() => (api.has("irDiagnostics") ? api.call("irDiagnostics") : null), [tick]);
  const store = useAsync(() => (api.has("storeStats") ? api.call("storeStats") : null), [tick]);
  const cur = useAsync(() => (api.has("baselineSummary") ? api.call("baselineSummary") : null), [tick]);
  const jobs = init.jobs || [];
  const baselines = init.baselines || [];
  const hasBaseline = cur.data?.version > 0 || baselines.length > 0;
  const NO_BASELINE = "Build or import a baseline first";
  const refresh = () => setTick((x) => x + 1);
  const toEpoch = (s) => Math.floor(Date.parse(`${s}:00Z`) / 1000);

  const openSummary = (s) => { setRun(s); refresh(); };
  const job = (label, fn) => runOp(label, fn).then((r) => { refresh(); return r; }, () => null);

  const onFiles = async (fileList) => {
    const files = [...fileList];
    for (const f of files) {
      const head = new TextDecoder().decode(new Uint8Array(await f.slice(0, 16).arrayBuffer()));
      const kind = classifyFile(f.name, head);
      try {
        if (kind === "report") {
          await runOp("importReport", async () => openSummary(api.openReportText(await readMaybeGzip(f), { label: f.name })));
          toast(`Opened ${f.name} (read-only)`);
        } else if (kind === "state") {
          if (!api.has("importState")) throw new Error(`${f.name}: importing a state ${NEEDS_ENGINE.toLowerCase()}`);
          const data = await f.arrayBuffer();
          await job("importState", () => api.call("importState", { baseline: name, data }, { transfer: [data] }));
          toast(`Imported ${f.name} as baseline ${name}`);
        } else if (kind === "config") {
          if (!api.has("setConfig")) throw new Error(`${f.name}: ${NEEDS_ENGINE}`);
          await api.call("setConfig", { config: JSON.parse(await f.text()) });
          toast(`Configuration from ${f.name} applied`);
        } else if (kind === "ir") {
          if (!api.has("importFiles")) throw new Error(`${f.name}: analysing IR files ${NEEDS_ENGINE.toLowerCase()}`);
          const data = await f.arrayBuffer();
          await job("importFiles", () => api.call("importFiles", { files: [{ name: f.name, data }] }, { transfer: [data] }));
        } else throw new Error(`${f.name}: not an IR, report, state or config file`);
      } catch (e) { toast(e.message, "error"); }
    }
  };

  const demo = () => job("demo", async (signal) => {
    const base = globalThis.WEBPRINT_DEMO_DATA || "data/";
    const r = await runDemo(api, base, { signal });
    setBadge(r.badge);
    openSummary(r.summary);
  });

  const doPlan = () => job("planIr", async () => setPlan(await api.call("planIr", { purpose: "baseline", earliest: toEpoch(bwin.earliest), latest: toEpoch(bwin.latest), budgetRows: budget, extras: true })));
  const build = (mode) => job("buildBaseline", (signal) => api.call("buildBaseline", { plan: plan && plan.window?.[0] === toEpoch(bwin.earliest) && plan.window?.[1] === toEpoch(bwin.latest) ? plan : { earliest: toEpoch(bwin.earliest), latest: toEpoch(bwin.latest), budgetRows: budget }, name, mode }, { signal }));
  const detect = () => job("detect", async (signal) => {
    const r = await api.call("detect", { plan: { earliest: toEpoch(lwin.earliest), latest: toEpoch(lwin.latest) }, learn, detail: true, baseline: name }, { signal });
    openSummary(await api.openRun(r.runId));
  });
  const doTune = (apply) => job("tune", async () => setTune(await api.call("tune", { apply })));
  const exportState = (b) => job("exportState", async () => { const r = await api.call("exportState", { baseline: b }); download(r.name, new Uint8Array(r.data), "application/gzip"); });

  return (
    <div class="wp-grid cols-2">
      <Card title="Source" sub={env.source === "splunk" ? "Rows come from Splunk through the app's search macros; each window is pulled in time slices." : env.source === "demo" ? "The demo reads static IR files of a synthetic estate." : "Drop IR files, a report or a state archive."}>
        {env.source === "splunk" && <p class="wp-small">The searches use the <span class="wp-mono">webprint_index</span> and <span class="wp-mono">webprint_sourcetype</span> macros (defaults: <span class="wp-mono">index=azure</span>, <span class="wp-mono">sourcetype=mscs:azure:eventhub</span>).{" "}
          <a class="wp-link" href={`${env.root}/${env.locale}/manager/${env.app}/admin/macros`} target="_blank" rel="noopener">Edit the macros</a>.</p>}
        <div class={`wp-drop${over ? " over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); onFiles(e.dataTransfer.files); }}>
          Drop IR files (<span class="wp-mono">.wpir.csv.gz</span>), a report (<span class="wp-mono">.json</span>, <span class="wp-mono">.json.gz</span>, results <span class="wp-mono">.jsonl</span>), a state archive (<span class="wp-mono">.tar.gz</span>) or a config here, or{" "}
          <label class="wp-link" style={{ cursor: "pointer", position: "relative" }}>choose files<input type="file" multiple class="wp-sr-only" onChange={(e) => onFiles(e.target.files)} data-testid="file-input" /></label>.
        </div>
        {env.source === "demo" && <div class="wp-row" style={{ marginTop: "10px" }}><button class="wp-btn primary" type="button" onClick={demo}>Run the demo again</button></div>}
      </Card>

      <Card title="Baseline" sub="Normal behaviour, learned from a long window. Large windows are sampled as whole time blocks within the row budget, so sessions stay whole.">
        <div class="wp-row">
          <label class="wp-field">Name<input value={name} onInput={(e) => setName(e.target.value.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64))} /></label>
          <label class="wp-field">From (UTC)<input type="datetime-local" value={bwin.earliest} onInput={(e) => setBwin({ ...bwin, earliest: e.target.value })} /></label>
          <label class="wp-field">To (UTC)<input type="datetime-local" value={bwin.latest} onInput={(e) => setBwin({ ...bwin, latest: e.target.value })} /></label>
          <label class="wp-field">Row budget<input type="number" min="100000" step="100000" value={budget} onInput={(e) => setBudget(Number(e.target.value) || 1000000)} /></label>
        </div>
        <div class="wp-row">
          <Btn api={api} method="planIr" onClick={doPlan}>Plan</Btn>
          <Btn api={api} method="buildBaseline" primary onClick={() => build("replace")}>Build</Btn>
          <Btn api={api} method="buildBaseline" disabled={!hasBaseline} disabledTitle={NO_BASELINE} onClick={() => build("append")}>Append</Btn>
        </div>
        {plan && <div class="wp-small" style={{ marginTop: "8px" }} data-testid="plan">
          {fmtNum(plan.blocks?.length)} blocks, about {fmtNum(plan.estRows ?? plan.estimates?.rows)} rows and {fmtBytes(plan.estBytes ?? plan.estimates?.bytes)} to transfer
          {plan.sampled ? ` (sampled: ${fmtPct(plan.fraction ?? plan.estimates?.fraction)} of the window)` : ""}.
          <div style={{ display: "flex", height: "14px", marginTop: "6px", background: "var(--surface-3)", borderRadius: "3px", position: "relative" }}>
            {(plan.blocks || []).map((b, i) => { const w0 = toEpoch(bwin.earliest), w1 = toEpoch(bwin.latest), s = (b.earliest ?? b[0]), e = (b.latest ?? b[1]);
              return <i key={i} title={`${fmtTime(s)} \u2192 ${fmtTime(e)}`} style={{ position: "absolute", left: `${(100 * (s - w0)) / (w1 - w0)}%`, width: `${Math.max(0.3, (100 * (e - s)) / (w1 - w0))}%`, top: 0, bottom: 0, background: "var(--accent)" }} />; })}
          </div>
        </div>}
        {cur.data?.version > 0 && <p class="wp-small" data-testid="current-baseline">Baseline in use: <b>{cur.data.name}</b> (version {cur.data.version}, {fmtNum(cur.data.rows)} sessions{cur.data.outlier_threshold !== null ? `, OUTLIER threshold ${fmtScore(cur.data.outlier_threshold)}` : ""}). It lives in this tab until you export it.</p>}
        <h3>Baselines saved in this browser</h3>
        {baselines.length ? <table class="wp-table"><thead><tr><th>Name</th><th>Version</th><th class="num">Sessions</th><th></th></tr></thead>
          <tbody>{baselines.map((b) => { const nm = b.name || b; return <tr key={nm}><td>{nm}</td><td>{b.version || b.current || "\u2013"}</td><td class="num">{fmtNum(b.sessions)}</td>
            <td><Btn api={api} method="exportState" onClick={() => exportState(nm)}>Export</Btn></td></tr>; })}</tbody></table>
          : <p class="wp-small wp-muted">None yet. Build one, or import a state archive (a Python-built baseline works too).</p>}
      </Card>

      <Card title="Analyse" sub="Score a live window against the baseline. Learn adds the window to the baseline afterwards; re-score never learns.">
        <div class="wp-row">
          <label class="wp-field">From (UTC)<input type="datetime-local" value={lwin.earliest} onInput={(e) => setLwin({ ...lwin, earliest: e.target.value })} /></label>
          <label class="wp-field">To (UTC)<input type="datetime-local" value={lwin.latest} onInput={(e) => setLwin({ ...lwin, latest: e.target.value })} /></label>
          <label class="wp-check"><input type="checkbox" checked={learn} onChange={(e) => setLearn(e.target.checked)} /> learn</label>
        </div>
        <div class="wp-row">
          <Btn api={api} method="detect" primary={hasBaseline} disabled={!hasBaseline} disabledTitle={NO_BASELINE} onClick={detect}>Analyse</Btn>
          <Btn api={api} method="tune" disabled={!hasBaseline} disabledTitle={NO_BASELINE} onClick={() => doTune(false)}>Tune</Btn>
          <Btn api={api} method="tune" disabled={!tune} disabledTitle="Run Tune first" onClick={() => doTune(true)}>Apply suggested threshold</Btn>
        </div>
        {!hasBaseline && api.has("detect") && <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }}>Build a baseline (or import a state archive) first; Analyse scores a window against it.</p>}
        {tune && <div style={{ marginTop: "8px" }}>
          <p class="wp-small">Leave-one-out similarity of {fmtNum(tune.sessions)} baseline sessions: p0.5 {fmtScore(tune.loo_p0_5)}, p1 {fmtScore(tune.loo_p1)}, p5 {fmtScore(tune.loo_p5)}, p50 {fmtScore(tune.loo_p50)}.
            Suggested OUTLIER threshold <b>{fmtScore(tune.suggested_outlier_threshold)}</b>.{tune.note ? ` ${tune.note}` : ""}</p>
          {tune.hist && <Chart option={binsOption({ hist: tune.hist, xName: "leave-one-out similarity", line: tune.suggested_outlier_threshold })} height={200} label="Leave-one-out similarities" />}
        </div>}
      </Card>

      <Card title="Jobs" sub="Runtime jobs checkpoint after every step and resume after a reload. A build or an analysis pauses while the tab sleeps and carries on when it wakes; after a reload, build again.">
        {jobs.length ? jobs.map((j) => <div class="wp-row" key={j.id}>
          <span class="wp-mono">{j.id}</span><span class="wp-small wp-muted">{j.kind} {"\u00b7"} {fmtNum((j.steps || []).filter((s) => s.done).length)} of {fmtNum((j.steps || []).length)} steps</span>
          <Btn api={api} method="resume" onClick={() => job("resume", () => api.call("resume", { jobId: j.id }))}>Resume</Btn>
          <button class="wp-btn" type="button" onClick={() => job("discard", () => api.call("discard", { jobId: j.id }))}>Discard</button>
        </div>) : <p class="wp-small wp-muted">No unfinished jobs.</p>}
        <details class="wp-details"><summary>Engine log ({fmtNum(logs.current.length)})</summary>
          <pre class="wp-pre">{logs.current.slice(-60).map((l) => `${new Date(l.at).toISOString().slice(11, 19)} ${l.level || "info"} ${l.message}`).join("\n") || "\u2013"}</pre></details>
      </Card>

      <Card title="Runs" sub="Analyses in this browser and reports opened in this tab.">
        <ErrorNote error={runs.error} />
        {runs.data?.length ? <VirtualTable rows={runs.data} rowKey={(r) => r.runId} height={Math.min(260, 30 * (runs.data.length + 1) + 2)} label="Runs"
          onRowClick={(r) => api.openRun(r.runId).then(openSummary, (e) => toast(e.message, "error"))} columns={[
            { key: "label", label: "Run", width: 200, render: (r) => r.label || r.runId, title: (r) => r.runId }, { key: "source", label: "From", width: 80, render: (r) => r.source || "engine" },
            { key: "sessions", label: "Sessions", width: 80, num: true, render: (r) => fmtNum(r.sessions) },
            { key: "anomalies", label: "Anomalies", width: 84, num: true, render: (r) => fmtNum(r.anomalies) },
            { key: "window", label: "Window (UTC)", width: 190, grow: true, render: (r) => (r.window ? `${shortTs(r.window.start)} \u2013 ${shortTs(r.window.end)}` : "\u2013"),
              title: (r) => (r.window ? `${r.window.start} \u2013 ${r.window.end}` : "") }]} />
          : <p class="wp-small wp-muted">No runs yet.</p>}
      </Card>

      <Card title="IR diagnostics" sub="Rows per category and the fill rate of every slot. A slot empty in all of a category's rows usually means a field spelling the IR does not list.">
        {!api.has("irDiagnostics") ? <p class="wp-small wp-muted">{NEEDS_ENGINE}</p> : diag.data ? <table class="wp-table">
          <thead><tr><th>Category</th><th class="num">Rows</th><th>Empty slots</th><th>Rejected</th></tr></thead>
          <tbody>{Object.entries(diag.data.categories || diag.data).map(([cat, d]) => <tr key={cat}><td>{cat}</td><td class="num">{fmtNum(d.rows)}</td>
            <td class="wp-small">{Object.entries(d.fill || {}).filter(([, v]) => v === 0).map(([k]) => k).join(", ") || "none"}</td>
            <td class="wp-small">{Object.entries(d.rejected || {}).map(([k, v]) => `${k} ${v}`).join(", ") || "none"}</td></tr>)}</tbody></table>
          : <p class="wp-small wp-muted">No IR read yet.</p>}
      </Card>

      <Card title="Vector store" sub="The baseline's session vectors.">
        {!api.has("storeStats") ? <p class="wp-small wp-muted">{NEEDS_ENGINE}</p> : store.data ? <dl class="wp-kv">
          <dt>Rows</dt><dd>{fmtNum(store.data.rows)}</dd><dt>Unique rows</dt><dd>{fmtNum(store.data.unique)}</dd><dt>Non-zeros</dt><dd>{fmtNum(store.data.nnz)}</dd>
          <dt>Segments</dt><dd>{fmtNum(store.data.segments)}</dd><dt>Bytes</dt><dd>{fmtBytes(store.data.bytes)}</dd>
          {store.data.postings && <><dt>Longest postings</dt><dd class="wp-small">{store.data.postings.slice(0, 10).map((p) => `${p[0]}: ${p[1]}`).join(", ")}</dd></>}
        </dl> : <p class="wp-small wp-muted">No baseline loaded.</p>}
      </Card>
    </div>
  );
}
