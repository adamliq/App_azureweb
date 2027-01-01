// The shell (DESIGN.md 13): header with status pills, capability banners, tabs, the job panel
// with Cancel, toasts, light and dark themes. Views get everything through Ctx.
import { useState, useEffect, useCallback, useRef, useMemo } from "preact/hooks";
import { createContext } from "preact";
import { fmtNum, rungLabel, storageLabel } from "./format.js";
import { CapabilityBanner, bannerNotes } from "./components/CapabilityBanner.jsx";
import { samplingText } from "./components/MemoryGuard.jsx";
import { SampledBadge } from "./components/SampledBadge.jsx";
import { sampledLine } from "../engine/sampling.js";
import { baselineSampling } from "./model/sampled.js";
import { Progress, viewOf } from "./components/Progress.jsx";
import { progressSinks } from "./model/api.js";
import { mergeSnap, stepOf, summaryText, jobTitle, PHASE_LABEL } from "./jobs.js";
import { stageLabel } from "../engine/progress.js";
import { crumbOf, saveCrumb, loadCrumb, clearCrumb, crumbText } from "./breadcrumb.js";
import { OverviewView } from "./views/overview.jsx";
import { AnomaliesView } from "./views/anomalies.jsx";
import { PatternsView } from "./views/patterns.jsx";
import { CampaignsView } from "./views/campaigns.jsx";
import { WorkersView } from "./views/workers.jsx";
import { IpsView } from "./views/ips.jsx";
import { AssetsView } from "./views/assets.jsx";
import { GraphView } from "./views/graph.jsx";
import { DataView } from "./views/data.jsx";
import { SettingsView } from "./views/settings.jsx";
import { InvestigateView } from "./views/investigate.jsx";
import { SearchBox } from "./components/SearchBox.jsx";
import { TargetBanner } from "./components/TargetBanner.jsx";
import { RenderClient } from "../render/client.js";
import { IpDrawer } from "./components/IpTimelapse.jsx";
import { strictIp } from "./model/timeline.js";
import { parseGraphParams, graphParams } from "./model/graphfilter.js";
import { TL_TEXT } from "./labels.js";
import { AllowlistDialogs } from "./components/Allowlist.jsx";
import { Matcher } from "./model/allowlist.js";

export const Ctx = createContext(null);

export const TABS = [
  ["overview", "Overview"], ["anomalies", "Anomalies"], ["patterns", "Patterns"], ["campaigns", "Campaigns"], ["workers", "Workers"],
  ["ips", "Threat IPs"], ["assets", "Assets"], ["graph", "Graph"], ["investigate", "Investigate"], ["data", "Data"], ["settings", "Settings"],
];
const SOURCE_LABEL = { splunk: "Splunk", demo: "demo", files: "files" };
const LOOKUP_KEY = "webprint:lookup";
const storedLookup = () => { try { return sessionStorage.getItem(LOOKUP_KEY) || null; } catch { return null; } };
/** The hash: "#tab", or "#investigate?hosts=a,b&resource=<key>&name=<display>" for the Assets
 * view's host filter (DESIGN.md 27), so a reload keeps it. */
export function parseHash(h) {
  const [tab, qs] = String(h || "").replace(/^#/, "").split("?", 2);
  const out = { tab, hosts: null, resource: null, resourceName: null, esMarks: null, tl: null, tlInvalid: false, graph: null, graphInvalid: false };
  // "#ips?tl=<ip>", "#graph?tl=<ip>": the time lapse drawer of one exact address (anything else is dropped)
  if (qs && (tab === "ips" || tab === "graph")) {
    const v = new URLSearchParams(qs).get("tl");
    if (v !== null) { out.tl = strictIp(v.slice(0, 64)); out.tlInvalid = !out.tl; }
  }
  // "#graph?scope=...&v=...": the Graph view's scope, filters and view options, each value checked
  // (graphfilter.js parseGraphParams); tl is read above
  if (qs && tab === "graph") {
    const p = new URLSearchParams(qs);
    p.delete("tl");
    const { state, invalid } = parseGraphParams(p);
    out.graph = state;
    out.graphInvalid = invalid;
  }
  // "#assets?es=1|0": the Assets view's ES context marks toggle (design ctx 11.6)
  if (qs && tab === "assets") { const e = new URLSearchParams(qs).get("es"); out.esMarks = e === "1" ? true : e === "0" ? false : null; }
  if (qs && tab === "investigate") {
    const p = new URLSearchParams(qs);
    const hs = (p.get("hosts") || "").split(",").map((x) => x.trim()).filter(Boolean).slice(0, 8);
    // a shared link carries these: plain text only, the name capped (it is shown as typed)
    const cap = (x, n) => { const cp = [...String(x || "")]; return cp.length ? cp.slice(0, n).join("") : null; };
    if (hs.length) { out.hosts = hs.map((x) => cap(x, 253)); out.resource = cap(p.get("resource"), 1024); out.resourceName = cap(p.get("name"), 80); }
  }
  return out;
}
/** The Assets ES marks toggle the user chose (null: the 30 % rule decides). Kept here, not in the
 * view, so every tab switch back to Assets writes it into the hash again ("#assets?es=1|0"). */
let esPrefMem;
export function esMarksPref() {
  if (esPrefMem !== undefined) return esPrefMem;
  try { esPrefMem = parseHash(globalThis.location?.hash).esMarks; } catch { esPrefMem = null; }
  return esPrefMem;
}
export function setEsMarksPref(v) { esPrefMem = v === true ? true : v === false ? false : null; }
/** The Graph view's state as the hash carries it (null: nothing chosen). Kept here, as the ES marks
 * toggle is, so a tab switch back to Graph writes it into the hash again. */
let graphPrefMem;
export function graphPref() {
  if (graphPrefMem !== undefined) return graphPrefMem;
  try { graphPrefMem = parseHash(globalThis.location?.hash).graph; } catch { graphPrefMem = null; }
  return graphPrefMem;
}
export function setGraphPref(st) { graphPrefMem = st && typeof st === "object" ? st : null; }
const graphHash = (f) => {
  const qs = graphParams({ ...(graphPref() || {}), tl: f?.tl || null });
  return qs ? `#graph?${qs}` : "#graph";
};
export const hashOf = (tab, f) => (tab === "graph" ? graphHash(f)
  : tab === "ips" && f?.tl && strictIp(f.tl) ? `#${tab}?${new URLSearchParams({ tl: strictIp(f.tl) })}`
  : tab === "investigate" && f?.lookupHosts?.length
  ? `#investigate?${new URLSearchParams({ hosts: f.lookupHosts.join(","), resource: f.lookupResource || "", name: f.lookupResourceName || "" })}`
  : tab === "assets" && esMarksPref() !== null ? `#assets?es=${esMarksPref() ? 1 : 0}` : `#${tab}`);

export function App({ api, env, boot = null }) {
  const engine = api.engine;
  const init = api.init || {};
  const [run, setRun] = useState(api.run);
  const [ladder, setLadder] = useState(init.ladder || null);
  const [caps] = useState(init.caps || null);
  const [gpuLost, setGpuLost] = useState(null);
  // a breadcrumb left by a job that never ended (the tab ran out of memory): splunk/PERFORMANCE.md "Memory guard"
  const [crashed, setCrashed] = useState(() => loadCrumb());
  const [tab, setTabState] = useState(() => {
    const h = parseHash(location.hash).tab;
    return TABS.some(([k]) => k === h) ? h : null;
  });
  const tabRef = useRef(tab);
  tabRef.current = tab;
  // jobs (progress v2, splunk/DESIGN.md 8.4): every runOp is a page job with its own panel state;
  // the engine's snapshots reach it through its AbortSignal's sink (model/api.js progressSinks)
  const jobsRef = useRef(new Map());
  const [jobs, setJobs] = useState([]);
  const [activeId, setActiveId] = useState(null);
  const [bgJob, setBgJob] = useState(null);         // the Splunk context post-pass (Threat IPs chip)
  const [clock, setClock] = useState(Date.now());
  const jobSeq = useRef(0);
  const jobHistory = useRef([]);
  const flushT = useRef(null);
  const lastFlush = useRef(0);
  // Splunk context generation: bumps when a run's context changed (late arrival, refresh, load)
  const [ctxGen, setCtxGen] = useState(0);
  // the IP allow-list (DESIGN.md 29): its entries as the engine stores them (per Splunk user, engine
  // storage, never localStorage), a generation that bumps when it changed, the page's dialogs and
  // the "Show allow-listed" toggle (page memory only, default off, no address)
  const [alGen, setAlGen] = useState(0);
  const [al, setAl] = useState(null);
  const [alAskState, alAsk] = useState(null);
  const [showAl, setShowAl] = useState(false);
  const alRef = useRef(null);
  alRef.current = al;
  const [toasts, setToasts] = useState([]);
  const [focus, setFocus] = useState(() => {
    const ph = parseHash(location.hash);
    const lookup = storedLookup();
    // the hash's host filter only narrows a search this tab made (no query: nothing to narrow)
    const hostsOk = !!lookup && !!ph.hosts;
    const tlOk = ph.tl && (ph.tab === "ips" || ph.tab === "graph");
    return { session: null, campaign: null, graph: null, pattern: null, lookup, target: null, ips: null, tl: tlOk ? ph.tl : null,
      lookupHosts: hostsOk ? ph.hosts : null, lookupResource: hostsOk ? ph.resource : null, lookupResourceName: hostsOk ? ph.resourceName : null };
  });
  const focusRef = useRef(focus);
  focusRef.current = focus;
  const [theme, setThemeState] = useState(() => {
    let t = null;
    try { t = localStorage.getItem("webprint:theme"); } catch { /* storage blocked */ }
    t = t || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.querySelector(".wp-root")?.setAttribute("data-theme", t);
    return t;
  });
  const setTheme = useCallback((t) => { document.querySelector(".wp-root")?.setAttribute("data-theme", t); setThemeState(t); }, []);
  const render = useMemo(() => new RenderClient(env.staticBase), [env.staticBase]);
  const logs = useRef([]);
  const top = useRef(null);
  // The sticky header + tabs: its height (it grows when the header wraps) for sticky panels below.
  useEffect(() => {
    const el = top.current;
    if (!el || typeof ResizeObserver === "undefined") return undefined;
    const set = () => el.closest(".wp-root")?.style.setProperty("--wp-top-h", `${Math.ceil(el.getBoundingClientRect().height)}px`);
    const ro = new ResizeObserver(set);
    ro.observe(el);
    set();
    return () => ro.disconnect();
  }, []);
  const [badge, setBadge] = useState(boot?.badge || null);
  // the baseline in use's sampling block (baselineSummary), read again whenever a job ends
  const [curSampling, setCurSampling] = useState(null);
  // the tab bar's scroll fade: on while more tabs are to the right
  const tabsRef = useRef(null);
  const [tabsMore, setTabsMore] = useState(false);
  const tabsFade = useCallback(() => { const e = tabsRef.current; if (e) setTabsMore(e.scrollWidth - e.scrollLeft - e.clientWidth > 2); }, []);
  useEffect(() => {
    const e = tabsRef.current;
    if (!e || typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(tabsFade);
    ro.observe(e);
    tabsFade();
    return () => ro.disconnect();
  }, []);

  // Toast timers pause while the pointer or keyboard focus is on the toast.
  const timers = useRef(new Map());   // id → { timer, left, at }
  const dropToast = useCallback((id) => {
    const tm = timers.current.get(id);
    if (tm) clearTimeout(tm.timer);
    timers.current.delete(id);
    setToasts((t) => t.filter((x) => x.id !== id));
  }, []);
  const armToast = useCallback((id, ms) => { timers.current.set(id, { timer: setTimeout(() => dropToast(id), ms), left: ms, at: Date.now() }); }, [dropToast]);
  const pauseToast = (id) => { const tm = timers.current.get(id); if (tm && tm.timer) { clearTimeout(tm.timer); timers.current.set(id, { timer: 0, left: Math.max(1500, tm.left - (Date.now() - tm.at)), at: 0 }); } };
  const resumeToast = (id) => { const tm = timers.current.get(id); if (tm && !tm.timer) armToast(id, tm.left); };
  const toast = useCallback((message, level = "info") => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((t) => [...t.slice(-2), { id, message, level }]);
    armToast(id, level === "error" ? 9000 : level === "warn" ? 6000 : 3000);
  }, [armToast]);

  const setTab = useCallback((t, f = null) => { setTabState(t); try { history.replaceState(null, "", hashOf(t, f || focusRef.current)); } catch { /* sandboxed */ } }, []);
  useEffect(() => { try { localStorage.setItem("webprint:theme", theme); } catch { /* storage blocked */ } }, [theme]);
  useEffect(() => { if (!tab) setTab(run ? "overview" : "data"); }, []);
  // a link whose time lapse address or graph filters are not valid: dropped, said once
  useEffect(() => {
    const ph = parseHash(location.hash);
    // on #graph a forged tl is one more graph key: one notice for the whole link
    const graphBad = ph.graphInvalid || (ph.tab === "graph" && ph.tlInvalid);
    if (ph.tlInvalid && !graphBad) toast("The time lapse address in the link was not a valid IP address and was ignored.", "warn");
    if (graphBad) toast("Some graph filters in the link were not valid and were ignored.", "warn");
  }, []);
  // a new tab opens at its top (a long view's scroll position would otherwise carry over and
  // leave the next view's first cards under the sticky header)
  const lastTab = useRef(tab);
  useEffect(() => {
    if (lastTab.current !== tab && lastTab.current !== null && window.scrollY > 0) window.scrollTo(0, 0);
    lastTab.current = tab;
  }, [tab]);

  // ------------------------------------------------------------------ jobs
  const TERMINAL = ["done", "failed", "cancelled"];
  const flushJobs = useCallback(() => {
    if (flushT.current) { clearTimeout(flushT.current); flushT.current = null; }
    lastFlush.current = Date.now();
    setJobs([...jobsRef.current.values()].map((j) => ({ ...j })));
  }, []);
  /** at most one render per 250 ms for ticks; stage changes, warnings and the end at once */
  const scheduleJobs = useCallback((now = false) => {
    if (now) { flushJobs(); return; }
    if (flushT.current) return;
    flushT.current = setTimeout(() => { flushT.current = null; flushJobs(); }, Math.max(0, 250 - (Date.now() - lastFlush.current)));
  }, [flushJobs]);
  /** The panel's polite live region: stage changes, first warnings and the end only, at most
   * 3 changes a second (a faster change waits; the end is spoken at once). */
  const LIVE_MS = 360;
  const setLive = useCallback((j, text) => {
    const now = Date.now();
    if (j.liveTimer) { clearTimeout(j.liveTimer); j.liveTimer = null; }
    // the end and Cancelling are never dropped, but they wait for the spacing too
    if (now - (j.liveAt || 0) >= LIVE_MS) { j.live = text; j.liveAt = now; return; }
    j.liveTimer = setTimeout(() => { j.liveTimer = null; j.live = text; j.liveAt = Date.now(); scheduleJobs(true); }, LIVE_MS - (now - j.liveAt));
  }, [scheduleJobs]);
  const logLine = (level, message) => { logs.current = [...logs.current.slice(-300), { at: Date.now(), level, message }]; };
  /** One engine event for page job `id` (its current phase when it has phases). */
  const onChild = useCallback((id, ev) => {
    const j = jobsRef.current.get(id);
    if (!j || TERMINAL.includes(j.status)) return;
    const holder = j.phases ? (j.phases.find((p) => p.state === "current") || j.phases[j.phases.length - 1]) : j;
    const prev = holder.child || null;
    const next = mergeSnap(prev, ev);
    if (next === prev) return;
    holder.child = next;
    // 0.1.8: the last fetch counters (numbers only) for the done line (finalized, re-queued slices)
    if (next.cur?.sub?.fetch) j.fetch = next.cur.sub.fetch;
    let now = false;
    const sid = next.cur?.id || null;
    const key = `${holder.id || ""}:${next.job ?? ""}:${sid}`;
    if (sid && key !== j.lastStage) {
      j.lastStage = key;
      saveCrumb(crumbOf(j, next));
      const { n, m } = stepOf(next.stages);
      setLive(j, m ? `Step ${n} of ${m}: ${stageLabel(sid)}` : stageLabel(sid));
      logLine("info", `${j.title}: ${stageLabel(sid)}${next.cur.detail ? ` (${next.cur.detail})` : ""}`);
      now = true;
    }
    for (const w of next.warn || []) {
      const wk = `${w.code}:${w.key || ""}`;
      if (j.warnSeen.has(wk)) continue;
      j.warnSeen.add(wk);
      logLine("warn", `${j.title}: ${w.text || w.code}`);
      if (!j.warnCodes.has(w.code)) { j.warnCodes.add(w.code); setLive(j, w.text || w.code); }
      now = true;
    }
    scheduleJobs(now);
  }, [scheduleJobs, setLive]);

  // the baseline in use may change when a job ends (build, import, demo, restore): its sampling
  const endedKey = jobs.filter((j) => TERMINAL.includes(j.status)).map((j) => j.id).join(",");
  useEffect(() => {
    if (!api.has?.("baselineSummary")) return undefined;
    let live = true;
    api.call("baselineSummary").then((s) => { if (live) setCurSampling(s?.sampling || null); }, () => {});
    return () => { live = false; };
  }, [engine, endedKey]);
  // elapsed time between events: one 1 s timer, only while a job runs
  const anyRunning = jobs.some((j) => !TERMINAL.includes(j.status));
  useEffect(() => {
    if (!anyRunning) return undefined;
    const t = setInterval(() => setClock(Date.now()), 1000);
    return () => clearInterval(t);
  }, [anyRunning]);

  useEffect(() => {
    if (!engine) return undefined;
    return engine.on((ev) => {
      if (ev.type === "progress") {
        if (ev.v >= 2) { if (ev.op === "ctxPostpass") setBgJob(TERMINAL.includes(ev.status) ? null : ev); }
        else {
          // v1 events (m_testJob, older engines) go to the newest running job without a v2 child
          const run = [...jobsRef.current.values()].reverse().find((j) => !TERMINAL.includes(j.status) && !(viewOf(j)?.v >= 2));
          if (run) onChild(run.id, ev);
        }
      } else if (ev.type === "log") {
        logs.current = [...logs.current.slice(-300), { at: Date.now(), ...ev }];
        if (ev.level === "warn" || ev.level === "error") toast(ev.message, ev.level);
      } else if (ev.type === "capsChanged") {
        if (ev.reason) { setGpuLost(ev.reason); toast(ev.reason, "warn"); }
        engine.call("status").then((s) => setLadder(s.ladder), () => {});
      } else if (ev.type === "stateChanged") toast("Another tab saved a baseline; reload to use it.", "info");
      else if (ev.type === "fatal") toast(`The engine stopped: ${ev.message}`, "error");
      else if (ev.type === "ctxChanged") {
        setCtxGen((g) => g + 1);
        if (!ev.pending && !ev.error) toast("Splunk context loaded", "info");
      }
    });
  }, [engine]);

  /** Close page job `id`: status, the summary (kept on the panel until dismissed or a new job). */
  const finishJob = useCallback((id, status, err = null) => {
    const j = jobsRef.current.get(id);
    if (!j) return;
    const views = j.phases ? j.phases.map((p) => p.child).filter(Boolean) : [j.child].filter(Boolean);
    const last = views[views.length - 1] || null;
    const failedChild = views.find((x) => x.summary && x.summary.status !== "done") || null;
    j.status = status;
    j.secs = (Date.now() - j.t0) / 1000;
    const curPhase = j.phases?.find((p) => p.state === "current") || null;
    if (j.phases) {
      for (const p of j.phases) {
        if (p.state === "current") { p.state = status === "done" ? "done" : status; p.secs = (Date.now() - (p.t0 || j.t0)) / 1000; }
      }
      // the demo's restore and verify run in finally blocks: the failing phase is the child's
      if (status !== "done" && failedChild) {
        const fp = j.phases.find((p) => p.child === failedChild);
        if (fp) for (const p of j.phases) if (p !== fp && p.state === status) p.state = "done";
        if (fp) fp.state = status;
      }
    }
    j.failedStage = status === "done" ? null : failedChild?.summary?.failedStage || last?.cur?.id || (curPhase ? null : null);
    if (status !== "done" && !j.failedStage && curPhase && !failedChild) j.failedPhase = curPhase.id;
    const items = Array.isArray(err?.errors) ? err.errors.slice(0, 10).map(String) : failedChild?.summary?.error?.items || null;
    j.error = err ? { name: err.name || "Error", message: err.message || String(err), items, more: Array.isArray(err?.errors) && err.errors.length > 10 ? err.errors.length - 10 : 0,
      detail: err.detail ?? failedChild?.summary?.error?.detail ?? null } : null;
    if (crumbOf(j)) clearCrumb();
    const withSum = [...views].reverse().find((x) => x.summary?.outcome) || null;
    j.outcome = withSum?.summary?.outcome || null;
    j.counts = { ...(withSum?.summary?.counts || last?.counts || {}) };
    j.warn = views.flatMap((x) => x.warn || []);
    j.summaryText = summaryText(j);
    if (status !== "done" && !j.failedStage && j.failedPhase && status !== "cancelled") j.summaryText = j.summaryText.replace(/^Failed/, `Failed during ${PHASE_LABEL[j.failedPhase] || j.failedPhase}`);
    j.cold0 = status === "done" && j.params?.baseline === "none" && !(j.counts.flagged ?? j.outcome?.anomalies);
    setLive(j, j.summaryText);
    logLine(status === "done" ? "info" : "warn", `${j.title}: ${j.summaryText}`);
    jobHistory.current = [...jobHistory.current.slice(-9), { id: j.id, name: j.name, title: j.title, status, secs: j.secs, summary: j.summaryText, at: Date.now() }];
    scheduleJobs(true);
  }, [scheduleJobs, setLive]);

  /** Run a long operation with the job panel and an error toast; fn(signal, track) → result.
   * opts: {quiet, params (the job's parameters for its title and second line), phases (the page
   * phases of a composite job: track.phase(id) starts one), demo, title}. */
  const runOp = useCallback(async (name, fn, { quiet = false, params = null, phases = null, demo = false, title = null } = {}) => {
    const ctl = new AbortController();
    const id = `job${++jobSeq.current}`;
    // a new job replaces the summaries of finished ones; running jobs stay
    for (const [k, x] of jobsRef.current) if (TERMINAL.includes(x.status)) jobsRef.current.delete(k);
    // a job whose fn takes the signal passes it to every engine call it makes, so its Cancel needs
    // only the abort; one whose fn ignores it (bench, graph, ...) can only be stopped by cancel-all
    // the control that started the job: focus goes back to it when its summary is dismissed
    const ae = typeof document !== "undefined" ? document.activeElement : null;
    const origin = ae && ae !== document.body && !ae.closest?.('[data-testid="job-panel"]') ? ae : null;
    const job = { id, name, params, demo, origin, status: "running", t0: Date.now(), ctl, child: null, signalled: fn.length > 0, warnSeen: new Set(), warnCodes: new Set(), lastStage: null,
      phases: phases ? phases.map((p) => ({ id: p, state: "pending", child: null })) : null };
    job.title = title || jobTitle(name, params || {}, { demo });
    job.live = job.title;
    job.liveAt = Date.now();
    jobsRef.current.set(id, job);
    setActiveId(id);
    progressSinks.set(ctl.signal, (ev) => onChild(id, ev));
    const track = {
      signal: ctl.signal,
      phase: (pid) => {
        const j = jobsRef.current.get(id);
        if (!j?.phases || TERMINAL.includes(j.status)) return;
        const t = Date.now();
        for (const p of j.phases) if (p.state === "current") { p.state = "done"; p.secs = (t - (p.t0 || j.t0)) / 1000; }
        let p = j.phases.find((x) => x.id === pid);
        if (!p) { p = { id: pid, state: "pending", child: null }; j.phases.push(p); }
        p.state = "current"; p.t0 = t;
        setLive(j, `Phase ${j.phases.indexOf(p) + 1} of ${j.phases.length}: ${PHASE_LABEL[pid] || pid}`);
        scheduleJobs(true);
      },
    };
    scheduleJobs(true);
    try {
      const r = await fn(ctl.signal, track);
      finishJob(id, "done");
      return r;
    } catch (e) {
      finishJob(id, e?.name === "AbortError" ? "cancelled" : "failed", e?.name === "AbortError" ? null : e);
      if (e.name === "AbortError") toast("Cancelled", "warn");
      else if (!quiet) toast(e.message, "error");
      throw e;
    } finally {
      // the ladder's counters (GPU queries, CPU re-runs) and a rung change after a lost device
      if (engine && api.has("status")) engine.call("status").then((st) => setLadder(st.ladder), () => {});
    }
  }, [toast, onChild, finishJob, scheduleJobs]);

  /** Cancel one job: only its own calls are cancelled (engine-client sends cancel({callId})). */
  const cancel = useCallback((job) => {
    const j = jobsRef.current.get(job?.id);
    if (!j || TERMINAL.includes(j.status)) return;
    j.status = "cancelling";
    setLive(j, "Cancelling");
    j.ctl.abort();
    // a job whose engine calls carry no signal (bench) can only be stopped by cancel-all; a job
    // that passes its signal never cancels another job's calls (even in a phase with no call yet)
    if (!j.signalled && !viewOf(j) && engine && api.has("cancel")) engine.call("cancel", {}).catch(() => {});
    scheduleJobs(true);
  }, [engine, scheduleJobs]);
  const dismissJob = useCallback((job) => {
    const origin = jobsRef.current.get(job.id)?.origin || null;
    const hadFocus = !!document.activeElement?.closest?.('[data-testid="job-panel"]');
    jobsRef.current.delete(job.id);
    const run = [...jobsRef.current.values()].reverse().find((x) => !TERMINAL.includes(x.status));
    setActiveId(run ? run.id : null);
    scheduleJobs(true);
    // the panel goes away with the focus in it: put the focus back on the control that started
    // the job when it is still there and usable, else on the tab panel (never on <body>)
    if (hadFocus) {
      requestAnimationFrame(() => {
        const ae = document.activeElement;
        if (ae && ae !== document.body && ae.isConnected) return;
        const ok = origin?.isConnected && !origin.disabled && origin.getClientRects().length > 0;
        (ok ? origin : document.getElementById("wp-panel"))?.focus({ preventScroll: !ok });
      });
    }
  }, [scheduleJobs]);
  const activeJob = jobs.find((j) => j.id === activeId) || [...jobs].reverse().find((j) => !TERMINAL.includes(j.status)) || null;
  const otherJobs = jobs.filter((j) => j !== activeJob && !TERMINAL.includes(j.status));

  const openRunSummary = useCallback((summary) => { setRun(summary); if (summary) setTab("overview"); }, []);
  // ------------------------------------------------------------------ IP allow-list
  useEffect(() => {
    if (!engine || !api.has("allowlistGet")) return;
    api.call("allowlistGet").then(setAl, () => setAl(null));
  }, [alGen]);
  const alMatcher = useMemo(() => (al?.entries?.length ? new Matcher(al.entries) : null), [al]);
  const runRef = useRef(run);
  runRef.current = run;
  /** Change the list (engine allowlistSet with the digest last seen); the open run's summary and the views refresh */
  const alSet = useCallback(async (args) => {
    const r = await api.call("allowlistSet", { ...args, base: alRef.current?.digest ?? null });
    if (r?.conflict) {
      setAlGen((g) => g + 1);
      toast("The IP allow-list was changed in another tab and has been reloaded: check it and try again.", "warn");
      return r;
    }
    if (r?.saved) {
      setAl((x) => ({ ...(x || {}), entries: r.entries, digest: r.digest }));
      const cur = runRef.current;
      if (cur && !cur.readOnly) { try { setRun(await api.openRun(cur.runId)); } catch { /* released */ } }
      setAlGen((g) => g + 1);
    }
    return r;
  }, [toast]);
  const openSession = useCallback((sid) => { setFocus((f) => ({ ...f, session: sid })); setTab("anomalies"); }, []);
  const openCampaign = useCallback((id) => { setFocus((f) => ({ ...f, campaign: id })); setTab("campaigns"); }, []);
  const showGraph = useCallback((g) => { setFocus((f) => ({ ...f, graph: g })); setTab("graph"); }, []);
  const openPattern = useCallback((id) => { setFocus((f) => ({ ...f, pattern: id })); setTab("anomalies"); }, []);
  /** Open the Workers view filtered ({campaign} or {ip}); the filter stays in page memory only */
  const openWorkers = useCallback((args = {}) => { setFocus((f) => ({ ...f, workers: { ...args, at: Date.now() } })); setTab("workers"); }, []);
  /** Open the Investigate view on an IP, a range, an entity id or a text (22.8). */
  /** opts (the Assets view): {hosts, resource, resourceName} keeps only sessions with an edge on a
   * listed host; a plain search clears it. */
  const investigate = useCallback((q, opts = null) => {
    const query = String(q ?? "").trim();
    try { sessionStorage.setItem(LOOKUP_KEY, query); } catch { /* storage blocked */ }
    const hosts = Array.isArray(opts?.hosts) && opts.hosts.length ? opts.hosts.map(String).slice(0, 8) : null;
    const nf = { ...focusRef.current, lookup: query, lookupAt: Date.now(), lookupHosts: hosts,
      lookupResource: hosts ? opts.resource || null : null, lookupResourceName: hosts ? opts.resourceName || null : null };
    focusRef.current = nf;
    setFocus(nf);
    setTab("investigate", nf);
    requestAnimationFrame(() => document.getElementById("wp-panel")?.scrollIntoView?.({ block: "start" }));
  }, []);
  /** The time lapse drawer of one exact address (Threat IPs, Graph): its opener gets focus back on close. */
  const drawerOpener = useRef(null);
  const openIpDrawer = useCallback((ip, opener = null) => {
    const a = strictIp(String(ip ?? ""));
    if (!a) { toast(TL_TEXT.invalid, "warn"); return; }
    drawerOpener.current = opener || (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    const nf = { ...focusRef.current, tl: a };
    focusRef.current = nf;
    setFocus(nf);
    try { history.replaceState(null, "", hashOf(tabRef.current, nf)); } catch { /* sandboxed */ }
  }, []);
  const closeIpDrawer = useCallback(() => {
    const nf = { ...focusRef.current, tl: null };
    focusRef.current = nf;
    setFocus(nf);
    try { history.replaceState(null, "", hashOf(tabRef.current, nf)); } catch { /* sandboxed */ }
  }, []);
  /** Open Threat IPs filtered: {q, resource: id, blocked, name, filter, anomalousOnly} (from Assets). */
  const openIps = useCallback((args) => { setFocus((f) => ({ ...f, ips: { ...args, at: Date.now() } })); setTab("ips"); }, []);
  /** Open Data's "Analyse one IP" card with the address (and a window) filled in. */
  const analyseTarget = useCallback((ips, window = null) => { setFocus((f) => ({ ...f, target: { ips: String(ips ?? ""), window, at: Date.now() } })); setTab("data"); }, []);

  // ARIA tabs: arrow keys, Home and End move between tabs (one tab stop for the bar).
  const onTabKey = (e) => {
    const i = TABS.findIndex(([k]) => k === tab);
    const n = TABS.length;
    const to = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const k = TABS[to][0];
    // Every tab button is always rendered, so focus moves in the same tick as the key press
    // (roving tabindex); the frame callback only re-asserts it if a re-render took it away.
    const el = () => document.getElementById(`tab-${k}`);
    el()?.focus();
    setTab(k);
    requestAnimationFrame(() => { if (document.activeElement !== el()) el()?.focus(); });
  };
  // 0.1.8 (design 8.1): the sampled baseline of the open run, or without a run the baseline in use
  const baseSmp = run ? baselineSampling(run.sampling) : baselineSampling(curSampling);
  const notes = bannerNotes({ caps, storage: init.storage, ladder, jobs: init.jobs || [], wasDiscarded: !!document.wasDiscarded, gpuLost, readOnlyRun: !!run?.readOnly,
    crashed: crashed ? crumbText(crashed, { stageLabel, fmtNum }) : null, sampled: run?.sampling?.live ? samplingText({ live: run.sampling.live }) : null,
    baseSampled: baseSmp ? sampledLine(baseSmp) : null });
  if (boot?.engineError) notes.unshift({ id: "engine", level: "error", text: `The browser engine did not start (${boot.engineError}). Imported reports still open read-only.` });
  const ctx = { api, engine, env, run, setRun: openRunSummary, ladder, setLadder, caps, runOp, toast, openSession, openCampaign, openPattern, jobs, bgJob, jobHistory,
    showGraph, focus, setFocus, setTab, openWorkers, logs, theme, render, badge, setBadge, init, investigate, analyseTarget, openIps, openIpDrawer, ctxGen, bumpCtx: () => setCtxGen((g) => g + 1),
    al, alGen, alSet, alMatcher, alAsk, showAl, setShowAl };

  return (
    <Ctx.Provider value={ctx}>
      <div class="wp-top" ref={top}>
      <header class="wp-header">
        <div class="wp-brand" title="webprint: Azure web sessions: outliers, clusters, patterns, campaigns">webprint<small>Azure web sessions: outliers, clusters, patterns, campaigns</small></div>
        <SearchBox onSearch={investigate} value={focus.lookup || ""} />
        <div class="wp-pills" data-testid="pills">
          <span class="wp-pill" title="Where the data comes from">source <b>{SOURCE_LABEL[env.source] || env.source}</b></span>
          {init.baselines?.length > 0 && <span class="wp-pill" title={`Baselines in this browser: ${init.baselines[0].name || init.baselines[0]}`}>baseline <b>{init.baselines[0].name || init.baselines[0]}</b>{init.baselines[0].version ? ` ${init.baselines[0].version}` : ""}</span>}
          {baseSmp && <SampledBadge sampling={baseSmp} />}
          {run && <span class="wp-pill" title={`${run.readOnly ? "An imported report (read-only)" : "The open analysis"}: ${run.label || run.runId}`}>run <b>{run.label || run.runId}</b>{run.readOnly ? " (read-only)" : ""}</span>}
          <span class={`wp-pill ${ladder?.rung ? "" : "warn"}`} data-testid="rung" title="The compute rung chosen by the capability check and benchmark">compute <b>{ladder ? rungLabel(ladder.rung, ladder.P) : engine ? "starting" : "none"}</b></span>
          <span class={`wp-pill ${init.storage === "memory" ? "warn" : ""}`} title="Where state and spills live">storage <b>{storageLabel(init.storage)}</b></span>
          {badge && <span class={`wp-pill ${badge.ok ? "ok" : "err"}`} data-testid="parity" title={badge.detail ? `${badge.text}: ${badge.detail}` : badge.text}>{badge.text}</span>}
          <button class="wp-iconbtn" type="button" title="Light or dark theme" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "Light" : "Dark"}</button>
          {env.inSplunk && !globalThis.WEBPRINT_MANUAL && <a class="wp-iconbtn" href={`${env.root}/${env.locale}/app/${env.app}/search`} title="Splunk search in this app">Search</a>}
        </div>
      </header>
      <nav class={`wp-tabs${tabsMore ? " more" : ""}`} ref={tabsRef} onScroll={tabsFade} role="tablist" aria-label="Views" onKeyDown={onTabKey}>
        {TABS.map(([k, label]) => (
          <button key={k} class="wp-tab" role="tab" type="button" id={`tab-${k}`} aria-selected={tab === k ? "true" : "false"} aria-controls="wp-panel"
            tabIndex={tab === k ? 0 : -1} onClick={() => setTab(k)}>
            {label}{k === "anomalies" && run?.anomalies ? <span class="count">{fmtNum(run.anomalies)}</span> : null}
          </button>))}
      </nav>
      </div>
      <CapabilityBanner notes={notes} onAction={setTab} runKey={run?.runId || ""} onDismiss={(id) => { if (id === "crashed") { clearCrumb(); setCrashed(null); } }} />
      <TargetBanner target={run?.target} onInvestigate={tab === "investigate" ? null : () => investigate((run.target.query?.length ? run.target.query : run.target.cidrs || []).join(" "))} />
      <main class="wp-main" id="wp-panel" role="tabpanel" tabIndex={-1} aria-labelledby={`tab-${tab}`}>
        {tab === "overview" && <OverviewView />}
        {tab === "anomalies" && <AnomaliesView />}
        {tab === "patterns" && <PatternsView />}
        {tab === "campaigns" && <CampaignsView />}
        {tab === "workers" && <WorkersView />}
        {tab === "ips" && <IpsView />}
        {tab === "assets" && <AssetsView />}
        {tab === "graph" && <GraphView />}
        {tab === "investigate" && <InvestigateView />}
        {tab === "data" && <DataView />}
        {tab === "settings" && <SettingsView />}
      </main>
      <Progress job={activeJob} others={otherJobs} now={clock && Date.now()} onCancel={cancel} onDismiss={dismissJob} onSwitch={setActiveId}
        onInvestigate={() => { const t = activeJob?.params?.target; if (t?.length) investigate(t.join(" ")); }} />
      <AllowlistDialogs ask={alAskState} onClose={() => alAsk(null)} />
      {focus.tl && run && <IpDrawer ip={focus.tl} opener={drawerOpener.current} onClose={closeIpDrawer} />}
      <div class="wp-toasts">{toasts.map((t) => (
        <div key={t.id} class={`wp-toast ${t.level}`} role={t.level === "error" || t.level === "warn" ? "alert" : "status"} title="Click to dismiss"
          onClick={() => dropToast(t.id)} onMouseEnter={() => pauseToast(t.id)} onMouseLeave={() => resumeToast(t.id)} onFocusIn={() => pauseToast(t.id)} onFocusOut={() => resumeToast(t.id)}>
          <span>{t.message}</span>
          <button class="wp-iconbtn x" type="button" aria-label="Dismiss notification" onClick={(e) => { e.stopPropagation(); dropToast(t.id); }}>{"\u2715"}</button>
        </div>))}</div>
      <footer class="wp-small wp-muted" style={{ padding: "0 20px 16px" }}>webprint {__WP_VERSION__} {"\u00b7"} {run?.window ? `window ${run.window.start} \u2013 ${run.window.end}` : "no run open"}</footer>
    </Ctx.Provider>
  );
}

/** The empty state for views that need an open run. */
export function NoRun({ setTab, what = "This view" }) {
  return (
    <div class="wp-empty"><h2>No analysis is open</h2>
      <div>{what} shows the open analysis. Build a baseline and analyse traffic on the{" "}
        <button class="wp-link" type="button" onClick={() => setTab("data")}>Data</button> tab, or open a report file there.</div></div>
  );
}
