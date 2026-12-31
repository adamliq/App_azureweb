// Progress v2 (splunk/DESIGN.md 8.4): the Tracker's throttle, sequence, size cap, warning
// dedupe, cancellation and idempotent end (T2); the ETA rules against Python (T3); the stage
// plans and what the engine emits for them, the classify stage and the truncation warning (T4);
// the catalog equal to webprint/progress.py (T6); the engine-client routing by call id and v1
// events (T7); the panel's words (jobs.js); and T1: the canonical report and the baseline are
// byte-identical with progress on (a jittery clock, every snapshot sent) and off.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import V from "../src/engine/generated/vectors.json" with { type: "json" };
import { STAGES, Tracker, NULL_TRACKER, planStages, etaSecs, stageLabel, MAX_BYTES, MAX_STAGES, MAX_WARN, curOf } from "../src/engine/progress.js";
import { EngineSession, engineMethods, jobParams } from "../src/engine/index.js";
import { EngineClient } from "../src/app/engine-client.js";
import { canonical } from "../src/engine/pyjson.js";
import { jobTitle, paramsLine, countsLine, etaText, rateLine, summaryText, mergeSnap, stepOf, splunkLine, computeLine, windowText } from "../src/ui/jobs.js";
import { STAGE_B_PENDING } from "./_util.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const sha = (s) => createHash("sha256").update(s).digest("hex");
const file = (n) => ({ name: n, data: readFileSync(join(DEMO, n)) });
const TGT = "203.0.113.150";

// ------------------------------------------------------------------------------- T6, T3

test("T6: the stage catalog equals webprint/progress.py STAGES (generated/vectors.json)", () => {
  assert.deepEqual(STAGES.map((x) => [...x]), V.progress.stages);
  assert.equal(new Set(STAGES.map((x) => x[0])).size, STAGES.length, "ids are unique");
  assert.equal(stageLabel("map"), "Reading records");
  assert.equal(stageLabel("classify"), "Classifying sessions");
  assert.equal(stageLabel("nope"), "nope");
});

test("T3: etaSecs equals Python's eta_secs on every vector, and the rules hold", () => {
  assert.ok(V.progress.eta.length > 200);
  for (const [d, t, s, e, a, want] of V.progress.eta) assert.equal(etaSecs(d, t, s, e, a), want, JSON.stringify([d, t, s, e, a]));
  assert.equal(etaSecs(50, null, 10, 1, 1), null, "no total, no ETA");
  assert.equal(etaSecs(4, 100, 10, 1, 1), null, "below 5 %");
  assert.equal(etaSecs(50, 100, 2.9, 10, 10), null, "before 3 s");
  assert.equal(etaSecs(100, 100, 30, 3, 3), null, "done");
  assert.equal(etaSecs(120, 100, 30, 3, 3), null, "past an estimate");
  assert.equal(etaSecs(50, 100, 5, 2, 10), 25, "the slower rate, rounded up to 5 s");
  assert.equal(etaSecs(100, 1000, 4, 1, 2.5), 900, "whole minutes above 60 s");
  assert.equal(etaSecs(100, 1000, 4, 0.95, 2.5), 960, "rounded up");
});

// ----------------------------------------------------------------------------------- T2

function fake(every = 250) {
  let t = 0;
  const evs = [];
  const tr = new Tracker({ emit: (e) => evs.push(e), job: 3, op: "detect", now: () => t, every, params: { source: "files" } });
  return { tr, evs, adv: (ms) => { t += ms; }, at: () => t };
}

test("T2: at most one snapshot per 250 ms in a hot loop; stage, warn and end send at once", async () => {
  const { tr, evs, adv } = fake();
  tr.plan(["map", "join", "reduce"]);
  tr.stage("map", { total: 10000, unit: "records" });
  assert.equal(evs.length, 1);
  for (let i = 0; i < 10000; i++) { adv(0.1); tr.add(1); tr.tick(); }       // 1 s of fake time
  const loop = evs.length - 1;
  assert.ok(loop >= 3 && loop <= 5, `hot loop sent ${loop}`);
  adv(60);
  tr.stage("join");
  assert.equal(evs.length, loop + 2, "a stage change is sent at once");
  adv(60);
  tr.warn("sampled", "sampling 6 blocks");
  assert.equal(evs.length, loop + 3, "a warning is sent at once");
  // two forced events within 50 ms are merged into one, sent by the timer
  tr.warn("retry", "slice a", "a");
  assert.equal(evs.length, loop + 3);
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(evs.length, loop + 4);
  adv(60);
  tr.end("done", { sessions: 3 });
  const last = evs[evs.length - 1];
  assert.equal(last.status, "done");
  assert.equal(last.summary.outcome.sessions, 3);
  assert.deepEqual(last.summary.stages.map((s) => s[0]), ["map", "join"]);
  assert.equal(last.stages.find((s) => s.id === "reduce").state, "skipped", "a planned stage that never ran");
  assert.equal(last.stages.find((s) => s.id === "map").n, 10000);
  for (let i = 1; i < evs.length; i++) assert.ok(evs[i].seq > evs[i - 1].seq, "seq is monotonic");
  assert.ok(evs.every((e) => e.v === 2 && e.job === 3 && e.op === "detect"));
  assert.deepEqual(evs[0].params, { source: "files" }, "params in the first event");
  assert.equal(evs[1].params, undefined);
  const n = evs.length;
  assert.equal(tr.end("failed"), last.summary, "end is idempotent");
  tr.stage("x"); tr.warn("y", "z"); tr.pulse();
  assert.equal(evs.length, n, "nothing after the end");
});

test("T2: rate only after two samples over a second; ETA only with a total; estimates past the total", () => {
  const { tr, evs, adv } = fake(0);
  tr.stage("fetch", { total: 1000, totalKind: "estimate", unit: "rows" });
  adv(300); tr.set({ done: 30 }).tick();
  assert.equal(evs.at(-1).cur.rate, undefined, "one interval under 1 s: no rate");
  adv(800); tr.set({ done: 110 }).tick();
  adv(3000); tr.set({ done: 400 }).tick();
  const c = evs.at(-1).cur;
  assert.ok(c.rate > 0);
  assert.equal(c.totalKind, "estimate");
  assert.ok(c.eta > 0 && c.eta % 5 === 0);
  adv(5000); tr.set({ done: 1200 }).tick();
  assert.equal(evs.at(-1).cur.eta, undefined, "past the estimate: no ETA");
  assert.match(countsLine(evs.at(-1).cur), /more than the estimated 1,000/);
  tr.stage("parse", { unit: "records" });
  adv(2000); tr.set({ done: 500 }).tick(); adv(2000); tr.set({ done: 900 }).tick();
  assert.ok(evs.at(-1).cur.rate > 0 && evs.at(-1).cur.eta === undefined, "no total: rate, no ETA");
});

test("T2: a snapshot stays within 2 KB with 32 stages and 20 warnings; warnings dedupe", () => {
  const { tr, evs, adv } = fake(0);
  const ids = [...STAGES.map((x) => x[0]), "extra_a", "extra_b", "extra_c", "extra_d", "extra_e", "extra_f", "extra_g", "extra_h"];
  tr.plan(ids);
  assert.equal(tr.stages.length, MAX_STAGES);
  for (const id of ids.slice(0, MAX_STAGES - 1)) { adv(100); tr.stage(id, { total: 123456789, unit: "sessions", done: 123456789, detail: "x".repeat(200) }); }
  for (let i = 0; i < 30; i++) tr.warn(`code_${i}`, `a warning text that is quite long and says a lot about slice ${i} `.repeat(3), `k${i}`);
  tr.warn("code_29", "again", "k29");
  assert.equal(tr.warns.length, MAX_WARN);
  assert.equal(tr.warns.at(-1).n, 2, "a repeat counts");
  adv(100); tr.tick();
  assert.ok(evs.every((e) => JSON.stringify(e).length <= MAX_BYTES), `max ${Math.max(...evs.map((e) => JSON.stringify(e).length))}`);
  assert.ok(evs.at(-1).cur.detail.length <= 80);
});

test("T2: tick throws AbortError after abort; pulse and quiet steps never do; NULL_TRACKER costs nothing", () => {
  const ctl = new AbortController();
  const tr = new Tracker({ emit: () => {}, signal: ctl.signal, op: "tune" });
  tr.stage("tune");
  tr.tick();
  ctl.abort();
  assert.throws(() => tr.tick(), (e) => e.name === "AbortError");
  assert.throws(() => tr.step("join"), (e) => e.name === "AbortError");
  tr.pulse();
  tr.step({ stage: "tune", done: 3, quiet: true });
  for (const k of ["plan", "stage", "set", "add", "count", "put", "compute", "warn", "tick", "pulse"]) assert.equal(NULL_TRACKER[k](), NULL_TRACKER);
  NULL_TRACKER.step("x");
  assert.equal(NULL_TRACKER.end(), null);
  // the legacy step adapter: strings, objects, inc, count, warn
  const evs = [];
  const t2 = new Tracker({ emit: (e) => evs.push(e), every: 0, op: "x" });
  t2.step("map");
  t2.step({ stage: "join", total: 4, unit: "shards", done: 0 });
  t2.step({ stage: "join", inc: 1, count: { sessions: 5 } });
  t2.step({ stage: "join", inc: 1, warn: { code: "w", text: "t" } });
  assert.equal(t2.cur.done, 2);
  assert.equal(t2.counts.sessions, 5);
  assert.equal(t2.warns[0].code, "w");
  assert.deepEqual(curOf({ type: "progress", stage: "step:1", done: 2, total: 6 }), { id: "step:1", done: 2, total: 6, totalKind: "exact", unit: undefined, rate: undefined });
});

// ----------------------------------------------------------------------------------- T4

test("T4: stage plans for every job and mode", () => {
  const P = (op, a, o) => planStages(op, a, o);
  assert.deepEqual(P("buildBaseline", { plan: {} }, { bare: true }).ids,
    ["plan", "fetch", "parse", "map", "join", "reduce", "cross", "fingerprint", "embed", "store", "patterns"]);
  assert.deepEqual(P("buildBaseline", { files: [1] }, { patterns: false }).ids, ["ingest", "map", "join", "reduce", "cross", "fingerprint", "embed", "store"]);
  assert.deepEqual(P("buildBaseline", { files: [1], mode: "append" }, { append: true }).ids, ["ingest", "map", "join", "reduce", "cross", "fingerprint", "embed", "store"]);
  const live = P("detect", { plan: {} }, { bare: true, context: "live" });
  assert.deepEqual(live.ids, ["context", "plan", "fetch", "parse", "map", "join", "reduce", "cross", "fingerprint", "neighbours", "clusters", "patterns", "classify", "ips", "results", "analyst", "attach"]);
  assert.deepEqual(live.skipped, {});
  assert.deepEqual(P("detect", { files: [1], target: { ips: [TGT] } }).skipped, { clusters: "targeted" });
  const cold = P("detect", { files: [1], target: { ips: [TGT] }, baseline: false });
  assert.deepEqual(cold.skipped, { neighbours: "no baseline", clusters: "no baseline" });
  assert.ok(!cold.ids.includes("save") && !cold.ids.includes("context"));
  assert.deepEqual(P("planIr").ids, ["plan"]);
  assert.deepEqual(P("tune").ids, ["tune"]);
  assert.deepEqual(P("importState").ids, ["import"]);
  assert.deepEqual(P("exportState").ids, ["export"]);
  assert.deepEqual(P("ctxFetch").ids, ["context"]);
  // params: never a token, URL or file contents
  const p = jobParams("detect", { files: [{ name: "a", data: new Uint8Array(3) }], target: { ips: [TGT], window: [1, 2] }, baseline: false }, {});
  assert.deepEqual(p, { source: "files", files: 1, window: [1, 2], target: [TGT], baseline: "none", learn: false, detail: true, context: false });
  assert.deepEqual(jobParams("buildBaseline", { plan: { earliest: 10, latest: 20, budgetRows: 5 }, name: "b", mode: "append" }, {}),
    { source: "splunk", window: [10, 20], mode: "append", baselineName: "b", budgetRows: 5 });
  // the target is the validated CIDRs only, never the text as typed ([] when any item is invalid)
  assert.deepEqual(jobParams("detect", { target: { ips: ["Authorization: Splunk abcdef0123", "not-an-ip"] } }).target, []);
  assert.deepEqual(jobParams("detect", { target: { ips: [TGT, "x"] } }).target, []);
  assert.deepEqual(jobParams("detect", { target: { ips: " 10.1.2.0/24, 2001:db8::1 " } }).target, ["10.1.2.0/24", "2001:db8::1"]);
  assert.deepEqual(jobParams("detect", { target: [TGT, `${TGT}/32`] }).target, [TGT]);
});

// ---------------------------------------------------------------------- T1 (and T4 on real runs)

const haveDemo = existsSync(join(DEMO, "manifest.json"));

test("T1: canonical reports and the baseline are identical with progress and the memory guard on and off (full, targeted, no baseline, append)", { skip: STAGE_B_PENDING, timeout: 1_800_000 }, async () => {
  const man = JSON.parse(readFileSync(join(DEMO, "manifest.json"), "utf8"));
  const cfg = JSON.parse(readFileSync(join(DEMO, man.config), "utf8"));
  const win = (man.target_report_cold || man.target_report).window;
  // a clock that jumps by random amounts (seeded): the output must not depend on it
  let seed = 12345, t = 0;
  const jitter = () => { seed = (seed * 1103515245 + 12345) % 2147483648; t += (seed % 997) / 3; return t; };
  const flow = async (on) => {
    const s = new EngineSession();
    // the memory guard (preflight, watchdog) is on with progress and off without: same bytes
    s.memGuard = on;
    s.resetConfig();
    s.setConfig({ config: cfg, replace: false });
    const evs = [];
    const opts = (op) => {
      if (!on) return {};
      const tr = new Tracker({ emit: (e) => evs.push(e), job: op, op, now: jitter, every: 0, merge: 0 });
      return { step: tr.step, tr };
    };
    const out = {};
    await s.buildBaseline({ files: man.baseline.map(file), name: "demo" }, opts("buildBaseline"));
    out.base = canonical({ rows: s.state.store.size, cfg: s.state.cfg.toDict(), summary: s.summary() });
    await s.tune({ apply: man.flow.tune_apply }, opts("tune"));
    const full = await s.detect({ files: man.live.map(file), detail: man.flow.detail, learn: man.flow.learn }, opts("detect"));
    out.full = s.exportRun({ runId: full.runId, format: "canonical" }).text;
    const tg = await s.detect({ files: man.live.map(file), target: { ips: [TGT], window: win } }, opts("detect"));
    out.target = s.exportRun({ runId: tg.runId, format: "canonical" }).text;
    const cold = await s.detect({ files: man.live.map(file), target: { ips: [TGT], window: win }, baseline: false }, opts("detect"));
    out.cold = s.exportRun({ runId: cold.runId, format: "canonical" }).text;
    await s.buildBaseline({ files: man.live.map(file), name: "demo", mode: "append" }, opts("buildBaseline"));
    out.append = canonical({ rows: s.state.store.size, cfg: s.state.cfg.toDict(), version: s.state.version });
    const after = await s.detect({ files: man.live.map(file), detail: true }, opts("detect"));
    out.after = s.exportRun({ runId: after.runId, format: "canonical" }).text;
    return { out, evs };
  };
  const off = await flow(false);
  const on = await flow(true);
  for (const k of Object.keys(off.out)) assert.equal(sha(on.out[k]), sha(off.out[k]), `${k}: progress changed the output`);
  assert.equal(sha(off.out.full), man.report.canonical_sha256, "the full run is still the Python report");
  if (man.target_report_cold) assert.equal(sha(off.out.cold), man.target_report_cold.canonical_sha256);
  assert.ok(on.evs.length > 50, `progress was on (${on.evs.length} events)`);
  const ids = new Set(on.evs.map((e) => e.cur?.id).filter(Boolean));
  for (const id of ["ingest", "map", "join", "reduce", "cross", "fingerprint", "embed", "store", "neighbours", "classify", "ips", "results", "analyst", "tune"]) assert.ok(ids.has(id), `stage ${id} seen`);
});

test("T4: engineMethods detect without a baseline: routed by call id, skipped stages, classify total, summary", { skip: !haveDemo && "no demo data", timeout: 900_000 }, async () => {
  const man = JSON.parse(readFileSync(join(DEMO, "manifest.json"), "utf8"));
  const cfg = JSON.parse(readFileSync(join(DEMO, man.config), "utf8"));
  const win = (man.target_report_cold || man.target_report).window;
  const evs = [];
  const host = { args: {}, emit: (e) => evs.push(e) };
  const m = engineMethods();
  const s = (host.wpEngine = new EngineSession());
  s.resetConfig();
  s.setConfig({ config: cfg, replace: false });
  const r = await m.detect({ files: man.live.map(file), target: { ips: [TGT], window: win }, baseline: false }, host, { id: 41 });
  const pe = evs.filter((e) => e.type === "progress");
  assert.ok(pe.length >= 5);
  assert.ok(pe.every((e) => e.v === 2 && e.job === 41 && e.op === "detect"));
  for (let i = 1; i < pe.length; i++) assert.ok(pe[i].seq > pe[i - 1].seq);
  assert.ok(pe.every((e) => JSON.stringify(e).length <= MAX_BYTES));
  assert.deepEqual(pe[0].params.target, [TGT]);
  assert.equal(pe[0].params.baseline, "none");
  const last = pe.at(-1);
  assert.equal(last.status, "done");
  const st = Object.fromEntries(last.stages.map((x) => [x.id, x]));
  assert.equal(st.neighbours.state, "skipped");
  assert.equal(st.neighbours.why, "no baseline");
  assert.equal(st.clusters.why, "no baseline");
  assert.ok(!("save" in st));
  // every emitted current stage is in the plan, in plan order; every planned stage is closed
  const plan = last.stages.map((x) => x.id);
  const seen = [...new Set(pe.map((e) => e.cur?.id).filter(Boolean))];
  let k = -1;
  for (const id of seen) { const i = plan.indexOf(id); assert.ok(i > k, `${id} out of order in ${plan}`); k = i; }
  assert.ok(last.stages.every((x) => x.state === "done" || x.state === "skipped"), JSON.stringify(last.stages));
  assert.equal(st.classify.state, "done");
  assert.equal(st.classify.unit, "anomalies");
  assert.equal(st.classify.n, last.counts.flagged, "classify counts the flagged sessions");
  const cls = pe.filter((e) => e.cur?.id === "classify");
  assert.ok(cls.every((e) => e.cur.total === last.counts.flagged), "classify total = flagged sessions");
  assert.equal(last.counts.classified, s.model(r.runId).r.anomalies.length);
  assert.equal(last.summary.outcome.runId, r.runId);
  assert.equal(last.summary.outcome.baseline, "none");
  assert.match(summaryText({ name: "detect", status: "done", secs: last.summary.secs, outcome: last.summary.outcome, counts: last.summary.counts, params: pe[0].params }), /^Done in \d+ s · \d+ sessions? · \d+ flagged/);

  // targeted with a baseline: clusters skipped (targeted); a low report_max_anomalies warns
  await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
  evs.length = 0;
  await m.detect({ files: man.live.map(file), target: { ips: [TGT], window: win } }, host, { id: 42 });
  const t = evs.filter((e) => e.type === "progress").at(-1);
  assert.equal(t.stages.find((x) => x.id === "clusters").why, "targeted");
  assert.equal(t.stages.find((x) => x.id === "neighbours").state, "done");
  s.setConfig({ config: { report_max_anomalies: 2 }, replace: false });
  s.state.cfg.report_max_anomalies = 2;
  evs.length = 0;
  await m.detect({ files: man.live.map(file), detail: false }, host, { id: 43 });
  const f = evs.filter((e) => e.type === "progress").at(-1);
  const w = f.warn.find((x) => x.code === "truncated");
  assert.ok(w, JSON.stringify(f.warn));
  assert.match(w.text, /^showing the 2 riskiest of \d+ flagged sessions$/);
  assert.equal(f.stages.find((x) => x.id === "clusters").state, "done", "a full run clusters");
  // a failing call ends its job as failed, with the error
  evs.length = 0;
  await assert.rejects(m.detect({ files: man.live.map(file), target: { ips: ["1.2.3.4:80"] } }, host, { id: 44 }));
  const fl = evs.filter((e) => e.type === "progress").at(-1);
  assert.equal(fl.status, "failed");
  assert.ok(fl.summary.error.message);
});

test("T5: a cancel after detect() changed the state is not a cancellation point: the run completes and is stored", { skip: !haveDemo && "no demo data", timeout: 900_000 }, async () => {
  const man = JSON.parse(readFileSync(join(DEMO, "manifest.json"), "utf8"));
  const cfg = JSON.parse(readFileSync(join(DEMO, man.config), "utf8"));
  for (const at of ["analyst"]) {
    const ctl = new AbortController();
    const host = { args: {}, emit: (e) => { if (e.type === "progress" && e.cur?.id === at && !ctl.signal.aborted) ctl.abort(); } };
    const m = engineMethods();
    const s = (host.wpEngine = new EngineSession());
    s.resetConfig();
    s.setConfig({ config: cfg, replace: false });
    await s.buildBaseline({ files: man.baseline.map(file), name: "demo" });
    const rows = s.state.store.size;
    const r = await m.detect({ files: man.live.map(file), learn: true, detail: true }, host, { id: 9, signal: ctl.signal });
    assert.ok(ctl.signal.aborted, `aborted at ${at}`);
    assert.ok(s.state.store.size > rows, "the run learned");
    assert.ok(s.runs.has(r.runId), "the learning run is stored, not half-done");
  }
});

// ----------------------------------------------------------------------------------- T7

test("T7: the engine client routes progress only to the call it belongs to; v1 events still reach listeners", () => {
  const c = new EngineClient("x/");
  c.mode = "worker";
  const got = { a: [], b: [], all: [] };
  c.pending.set(1, { resolve() {}, reject() {}, onProgress: (e) => got.a.push(e) });
  c.pending.set(2, { resolve() {}, reject() {}, onProgress: (e) => got.b.push(e) });
  c.on("progress", (e) => got.all.push(e));
  c._onMessage({ type: "event", ev: { type: "progress", v: 2, job: 2, seq: 1 } });
  c._onMessage({ type: "event", ev: { type: "progress", job: "test-7", stage: "step:1", done: 2, total: 6 } });
  assert.equal(got.a.length, 0, "never another call's progress");
  assert.equal(got.b.length, 1);
  assert.equal(got.all.length, 2);
  // the page merges v1 onto cur
  const v = mergeSnap(null, got.all[1]);
  assert.equal(v.cur.id, "step:1");
  assert.equal(v.cur.done, 2);
});

// --------------------------------------------------------------------------- the panel's words

test("jobs.js: titles, params line, counts, rate/ETA, Splunk and compute lines, summaries, stale seq", () => {
  assert.equal(jobTitle("detect", { target: [TGT], baseline: "none" }), `Analysing ${TGT} (no baseline)`);
  assert.equal(jobTitle("detect", { target: [TGT, "198.51.100.7"], baseline: "used" }), `Analysing ${TGT}, +1 against the baseline`);
  assert.equal(jobTitle("detect", { target: [TGT], baseline: "none" }, { demo: true }), `Demo: analysing ${TGT} (no baseline)`);
  assert.equal(jobTitle("buildBaseline", { mode: "append", baselineName: "b" }), 'Adding to baseline "b"');
  assert.equal(jobTitle("buildBaseline", { mode: "replace", baselineName: "b" }), 'Building baseline "b"');
  assert.equal(jobTitle("planIr", {}), "Estimating the window");
  const now = Date.UTC(2026, 11, 24, 12, 0, 0) / 1000;
  assert.equal(windowText([now - 86400, now], now), "last 24 h");
  assert.equal(windowText([Date.UTC(2026, 11, 12, 10) / 1000, Date.UTC(2026, 11, 12, 14) / 1000], now), "12 Dec 10:00\u201314:00 UTC");
  assert.equal(paramsLine({ source: "splunk", baseline: "none", learn: false, context: false }), "Splunk \u00b7 baseline: not used \u00b7 learn off \u00b7 context off");
  assert.equal(countsLine({ id: "fetch", done: 212000, total: 412000, totalKind: "estimate", unit: "rows", sub: { slices: [7, 20], bytes: 81234567 } }),
    "212,000 / ~412,000 rows \u00b7 7/20 slices \u00b7 77.5 MB");
  assert.equal(countsLine({ id: "map" }, {}), "Working\u2026");
  assert.equal(countsLine({ id: "ingest", done: 3 * 1048576, unit: "bytes" }), "3.0 MB read");
  assert.equal(etaText({ eta: 10, totalKind: "estimate" }), "about 10 s left (estimate)");
  assert.equal(etaText({ eta: 180, totalKind: "exact" }), "about 3 min left");
  assert.equal(etaText({}), "");
  assert.equal(rateLine({ rate: 21800, unit: "rows", eta: 10, totalKind: "estimate" }), "21,800 rows/s \u00b7 about 10 s left (estimate)");
  assert.equal(splunkLine({ splunk: { sid: "1703.7", state: "RUNNING", pct: 64, events: 51000 }, pages: 31, mode: "export" }),
    "Search job 1703.7 \u00b7 running 64% \u00b7 51,000 events \u00b7 page 31 \u00b7 export mode");
  assert.equal(computeLine({ rung: "wasm", P: 4 }), "Compute: WebAssembly \u00b7 4 workers");
  assert.equal(computeLine({ rung: "gpu", P: 4, fellBack: "lost" }), "Compute: WebGPU lost \u2192 WebAssembly \u00b7 4 workers");
  assert.deepEqual(stepOf([{ state: "done" }, { state: "skipped" }, { state: "current" }, { state: "pending" }]), { n: 2, m: 3 });
  assert.equal(summaryText({ name: "detect", status: "done", secs: 9, params: { baseline: "none" }, outcome: { sessions: 214, anomalies: 0 }, counts: { flagged: 0 } }),
    "Done in 9 s \u00b7 214 sessions \u00b7 0 flagged (no baseline: only a strong attack match flags a session)");
  // the elapsed clock and the summary round the same way (down): 1.6 s is 0:01 and "1 s"
  assert.equal(summaryText({ name: "detect", status: "done", secs: 1.6, outcome: { sessions: 4 }, counts: { flagged: 2 } }), "Done in 1 s \u00b7 4 sessions \u00b7 2 flagged");
  assert.equal(summaryText({ name: "tune", status: "done", secs: 119.6 }), "Done in 1 min 59 s");
  assert.equal(summaryText({ name: "detect", status: "done", secs: 41.2, outcome: { sessions: 5120 }, counts: { flagged: 12, patterns: 4, campaigns: 1 } }),
    "Done in 41 s \u00b7 5,120 sessions \u00b7 12 flagged \u00b7 4 pattern matches \u00b7 1 campaign");
  assert.equal(summaryText({ name: "detect", status: "cancelled", secs: 12, failedStage: "fetch" }), "Cancelled during Fetching from Splunk after 12 s. Nothing was saved.");
  assert.equal(summaryText({ name: "detect", status: "failed", secs: 1, failedStage: "fetch", error: { message: "HTTP 503" } }), "Failed during Fetching from Splunk: HTTP 503");
  assert.match(summaryText({ name: "buildBaseline", status: "done", secs: 3, outcome: { version: 7, sessions: 100, name: "b" } }), /baseline "b" v7/);
  const a = mergeSnap(null, { type: "progress", v: 2, job: 1, seq: 3, params: { x: 1 } });
  assert.equal(mergeSnap(a, { type: "progress", v: 2, job: 1, seq: 2 }), a, "a stale seq is ignored");
  const b = mergeSnap(a, { type: "progress", v: 2, job: 1, seq: 4 });
  assert.deepEqual(b.params, { x: 1 }, "params are kept");
  assert.equal(mergeSnap(b, { type: "progress", v: 2, job: 1, seq: 0 }), b, "a queue snapshot never replaces the job's own");
});
