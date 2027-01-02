// 0.1.8 stage B: the baseline budget planner, the sampling block, the SPL window clause, the
// baseline memory model and the k re-plan (design 3-5, R1-R12, R22-R24)
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { planBaseline, censusModel, suggestDays, makePlan, refusalText, stratumOf, BB } from "../src/ingest/plan.js";
import { windowArgs, windowWhere, windowWebSearch, targetWebSearch, irSearch } from "../src/ingest/spl.js";
import { checkSampling, fmtBp, sampledLine, kqlLine, sampledArg } from "../src/engine/sampling.js";
import { estimateBaseline, rowsThatFitBaseline, baselineRowsMax, deviceBudget, MEM } from "../src/engine/memmodel.js";
import { Watchdog, preflightBaseline, MemoryGuardError } from "../src/engine/watchdog.js";
import { validateState } from "../src/vdb/statefs.js";
import { SplunkClient } from "../src/ingest/rest.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { EngineSession } from "../src/engine/index.js";
import { startMock } from "./mock/mocksplunk.mjs";
import VEC from "../src/engine/generated/vectors.json" with { type: "json" };

const HOUR = 3600, DAY = 86400;
const T0 = Date.UTC(2026, 11, 7) / 1000;                 // a Monday, 00:00 UTC
const mulberry = (s) => () => { s = (s + 0x6d2b79f5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
function week(seed, { days = 7, base = 1000, spread = 4000 } = {}) {
  const r = mulberry(seed);
  return Array.from({ length: days * 24 }, (_, i) => [T0 + i * HOUR, Math.round(base + r() * spread * (1 + Math.sin((i % 24) / 24 * 2 * Math.PI)))]);
}
const fineOf = (census) => census.flatMap(([t, c]) => [0, 1, 2, 3].map((q) => [t + q * 900, Math.round(c / 4)]));

test("sampling block: vectors (ok, bad), the arg, the line, the KQL line, fmtBp", () => {
  const V = VEC.sampling;
  for (const d of V.ok) assert.deepEqual(checkSampling(d), d);
  for (const d of V.bad) assert.throws(() => checkSampling(d), undefined, JSON.stringify(d));
  assert.equal(sampledArg(V.ok[0]), V.arg);
  assert.equal(sampledLine(V.ok[0]), V.line);
  assert.equal(kqlLine(V.ok[0]), V.kql);
  for (const [bp, s] of V.fmt_bp) assert.equal(fmtBp(bp), s);
});

test("SPL window clause = ir.py (vectors), numbers only", () => {
  for (const v of VEC.window_spl) {
    assert.equal(windowWhere(v.a, v.b), v.where);
    assert.equal(windowWebSearch(v.a, v.b), v.web);
    assert.equal(windowWebSearch(v.a, v.b, { cisa: false }), v.web_nocisa);
    assert.equal(irSearch("web", null, { window: [v.a, v.b] }), v.web);
    assert.equal(targetWebSearch(["203.0.113.0/24"], { window: [v.a, v.b] }), v.target);
  }
  // injection: anything but two numbers a < b is refused, never pasted
  for (const w of [["1", "2"], [1, "2) OR 1=1"], [5, 5], [6, 5], [1], null, [NaN, 3], [1, Infinity]]) assert.equal(windowArgs(w), null, JSON.stringify(w));
  assert.throws(() => windowWhere("1 | delete", 5));
});

test("planner: R1 exact when it fits, D2 raise, user budget never raised, the minimum refuses", () => {
  const census = week(1);
  const total = census.reduce((n, [, c]) => n + c, 0);
  const o = { census, fine: fineOf(census), rowsPerEvent: 1, rowsMax: 1_500_000 };
  const ex = planBaseline(T0, T0 + 7 * DAY, { ...o, budgetRows: total - 1 });
  assert.equal(ex.exact, true, "R1: a default budget below the total but within rowsMax is exact");
  assert.equal(ex.budget.source, "raised");
  const k20 = planBaseline(T0, T0 + 7 * DAY, { ...o, rowsPerEvent: 100 });
  assert.equal(k20.exact, false);
  assert.ok(k20.sampling.fraction_bp >= 200 && k20.rows <= k20.budget.rows, JSON.stringify(k20.budget));
  assert.equal(k20.sampling.tile_s, 900, "a large k goes down the ladder to 15 min");
  assert.deepEqual(checkSampling(k20.sampling), k20.sampling);
  // the user's budget is never raised: 2 % of the rows do not fit 50 000
  const user = planBaseline(T0, T0 + 7 * DAY, { ...o, rowsPerEvent: 100, budgetRows: 50_000, budgetSource: "user" });
  assert.equal(user.refused.code, "sample_below_min");
  assert.equal(user.budget.source, "user");
  assert.match(refusalText(user.refused, { earliest: T0, latest: T0 + 7 * DAY, o: { ...o, rowsPerEvent: 100, budgetRows: 50_000, budgetSource: "user" } }).text ?? String(refusalText(user.refused, { earliest: T0, latest: T0 + 7 * DAY, o })), /%/);
  assert.equal(planBaseline(T0, T0 + 7 * DAY, { ...o, rowsPerEvent: 100, minBp: 10000 }).refused.code, "sample_disabled");
  // R8: no fine census, no sub-hour tile
  const nofine = planBaseline(T0, T0 + 7 * DAY, { ...o, fine: null, rowsPerEvent: 100 });
  assert.ok(nofine.refused || nofine.sampling.tile_s >= HOUR);
});

test("planner property: 300 seeded cases never exceed the budget, meet the minimum, are deterministic", () => {
  const r = mulberry(7);
  for (let i = 0; i < 300; i++) {
    const census = week(i + 11, { days: 1 + Math.floor(r() * 7), base: Math.floor(r() * 3000), spread: Math.floor(r() * 8000) });
    const latest = census[census.length - 1][0] + HOUR;
    const k = [0.5, 1, 3, 10, 40][Math.floor(r() * 5)];
    const o = { census, fine: r() < 0.7 ? fineOf(census) : null, rowsPerEvent: k, rowsMax: 100_000 * (1 + Math.floor(r() * 20)),
      budgetRows: r() < 0.5 ? null : 100_000 * (1 + Math.floor(r() * 10)), budgetSource: r() < 0.3 ? "user" : "default",
      minBp: 100 * (1 + Math.floor(r() * 10)), pushdown: ["off", "sampled", "on"][Math.floor(r() * 3)], pad: 300, seed: i,
      now: r() < 0.3 ? latest + 1800 : null };
    const p = planBaseline(T0, latest, o);
    const again = planBaseline(T0, latest, o);
    assert.deepEqual(again, p, "deterministic");
    if (p.refused) { assert.equal(p.blocks.length, 0); continue; }
    if (p.exact) { assert.ok(p.budget.source === "user" ? p.totalRows <= p.budget.rows : p.totalRows <= Math.max(p.budget.rows, o.rowsMax)); continue; }
    const s = p.sampling;
    assert.deepEqual(checkSampling(s), s);
    assert.ok(p.rows <= s.budget_rows, `case ${i}: ${p.rows} > ${s.budget_rows}`);
    assert.ok(s.fraction_bp >= s.min_bp, `case ${i}: below the minimum`);
    assert.ok(s.budget_rows <= Math.max(o.rowsMax, o.budgetSource === "user" ? o.budgetRows ?? 0 : 0));
    if (o.budgetSource === "user" && o.budgetRows) assert.equal(s.budget_rows, o.budgetRows);
    for (const [a, b] of s.blocks) { assert.ok(a >= T0 && b <= latest && a < b); if (o.now) assert.ok(b <= Math.floor(o.now / HOUR) * HOUR - BB.late_s, "R10: no late tile"); }
    assert.ok(BB.tile_ladder_s.includes(s.tile_s));
    if (!o.fine) assert.ok(s.tile_s >= HOUR, "R8");
  }
});

test("planner: the same plan in another process and time zone (R11, D8 UTC strata)", () => {
  const code = `import { planBaseline } from ${JSON.stringify(new URL("../src/ingest/plan.js", import.meta.url).href)};
    const T0 = ${T0}; const c = Array.from({ length: 168 }, (_, i) => [T0 + i * 3600, 1000 + (i * 7919) % 3000]);
    const f = c.flatMap(([t, n]) => [0, 1, 2, 3].map((q) => [t + q * 900, Math.round(n / 4)]));
    process.stdout.write(JSON.stringify(planBaseline(T0, T0 + 7 * 86400, { census: c, fine: f, rowsPerEvent: 20, rowsMax: 1500000 })));`;
  const run = (tz) => execFileSync(process.execPath, ["--input-type=module", "-e", code], { env: { ...process.env, TZ: tz } }).toString();
  const a = run("UTC"), b = run("Asia/Kolkata"), c = run("America/St_Johns");
  assert.equal(a, b); assert.equal(a, c);
  assert.ok(JSON.parse(a).sampling);
  assert.equal(stratumOf(T0), 2, "Monday 00:00 UTC");
});

test("R12 suggestDays: the newest whole days that plan", () => {
  const census = week(3);
  const o = { census, fine: fineOf(census), rowsPerEvent: 100, rowsMax: 1_500_000, minBp: 500 };
  const p = planBaseline(T0, T0 + 7 * DAY, o);
  assert.equal(p.refused?.code, "sample_below_min");
  const n = suggestDays(T0, T0 + 7 * DAY, o);
  assert.ok(n === null || (n >= 1 && n <= 6));
  if (n) assert.equal(planBaseline(T0 + 7 * DAY - n * DAY, T0 + 7 * DAY, o).refused, null);
});

test("makePlan baseline: sampled web slices carry the pushdown, the key holds the sample inputs", () => {
  const census = week(5);
  const ctx = { census, fine: fineOf(census), pad: 300, rowsPerEvent: 50, rowsMax: 1_500_000, windowPushdown: "sampled" };
  const p = makePlan({ purpose: "baseline", earliest: T0, latest: T0 + 7 * DAY, extras: false }, ctx);
  assert.equal(p.sampled, true);
  assert.ok(p.sampling && p.pushdown);
  assert.ok(p.slices.filter((s) => s.kind === "web").every((s) => s.pushdown === true));
  const off = makePlan({ purpose: "baseline", earliest: T0, latest: T0 + 7 * DAY, extras: false, windowPushdown: "off" }, ctx);
  assert.ok(off.slices.every((s) => !s.pushdown));
  const small = makePlan({ purpose: "baseline", earliest: T0, latest: T0 + 7 * DAY, extras: false }, { ...ctx, rowsPerEvent: 1 });
  assert.equal(small.sampled, false);
  assert.equal(small.sampling ?? null, null);
  assert.ok(small.slices.every((s) => !s.pushdown), "an exact plan has no clause");
});

test("makePlan baseline (review F1): a sampled plan's extras are edge-padded and charged to the budget", () => {
  // 50.4M events a week, a fifth of them extras (k = 1), pad 3600 s, 15-minute tiles possible
  const census = [], xcensus = [], fine = [];
  for (let h = 0; h < 7 * 24; h++) {
    census.push([T0 + h * HOUR, 300_000]); xcensus.push([T0 + h * HOUR, 60_000]);
    for (let q = 0; q < 4; q++) fine.push([T0 + h * HOUR + q * 900, 75_000]);
  }
  const ctx = { census, xcensus, fine, pad: 3600, rowsPerEvent: 1, extrasPerEvent: 1, edgePad: true, windowPushdown: "sampled", sliceRows: 111_848, minSlice: 10 };
  const req = { purpose: "baseline", earliest: T0, latest: T0 + 7 * DAY, extras: true, rowsMax: 1_400_000, budgetSource: "default" };
  const p = makePlan(req, ctx);
  assert.equal(p.sampled, true);
  const xs = p.slices.filter((s) => s.kind === "extras");
  assert.ok(xs.length > 0 && xs.every((s) => s.edgePad === true));
  for (const [a, b] of p.blocks) {
    const mine = xs.filter((s) => s.window[0] === a && s.window[1] === b).sort((x, y) => x.earliest - y.earliest);
    assert.ok(mine.length > 0);
    assert.equal(mine[0].earliest, a - 3600);
    assert.equal(mine[mine.length - 1].latest, b + 3600);
    for (let i = 1; i < mine.length; i++) assert.equal(mine[i].earliest, mine[i - 1].latest, "disjoint, consecutive _time ranges");
  }
  // the extras estimate is what is fetched (the pad included), and it fits the budget
  const model = censusModel({ census, xcensus, k: 1, kx: 1 });
  const fetched = xs.reduce((n, s) => n + model.extrasRows(s.earliest, s.latest), 0);
  assert.ok(Math.abs(p.extrasEstRows - fetched) <= xs.length, `${p.extrasEstRows} vs ${fetched}`);
  const kept = p.blocks.reduce((n, [a, b]) => n + model.rows(a, b), 0);
  const padX = p.blocks.reduce((n, [a, b]) => n + model.extrasRows(a - 3600, a) + model.extrasRows(b, b + 3600), 0);
  assert.ok(kept + padX <= p.budget.rows, `kept ${kept} + extras pad ${padX} over the budget ${p.budget.rows}`);
  // the watchdog fed the rows the plan fetches does not stop the build
  const wd = new Watchdog({ budget: deviceBudget({ budgetGB: 2 }), base: {}, kind: "baseline", cage: MEM.cage });
  wd.plan = p;
  const rows = p.fetchEstRows + fetched;
  assert.doesNotThrow(() => wd.rows(rows, rows * 520, "fetch"));
  assert.ok(p.sampling.fraction_bp >= p.minBp, "still at or above the minimum fraction");
});

test("memmodel v5 and v6: the baseline model, its inverse and the Row budget maximum", () => {
  assert.equal(MEM.version, 6);
  let last = 0;
  for (const rows of [0, 1e5, 5e5, 1e6, 2e6]) { const e = estimateBaseline({ rows }).peak; assert.ok(e >= last); last = e; }
  const held = estimateBaseline({ rows: 1e6, fetchRows: 1e8 }).parts.held;
  assert.ok(held <= MEM.holdBytes + 2 * MEM.sliceHoldBytes, "the held text is bounded by the collect");
  const rebuild = estimateBaseline({ rows: 1e6, baseSessions: 600_000 }).peak;
  assert.ok(rebuild > estimateBaseline({ rows: 1e6 }).peak, "R22: the current state counts");
  const G = 2 ** 30;
  const fit = rowsThatFitBaseline(2 * G);
  assert.ok(estimateBaseline({ rows: fit }).peak <= 2 * G && estimateBaseline({ rows: fit + 1000 }).peak > 2 * G);
  const mx = baselineRowsMax(2 * G);
  assert.equal(mx % 100000, 0);
  assert.ok(mx <= 0.9 * fit && mx >= 1_000_000);
});

test("baseline preflight and watchdog: refused plans, block verdicts, abort at 1.00", () => {
  const budget = { bytes: 2 ** 30, source: "default" };
  assert.throws(() => preflightBaseline({ refused: { code: "sample_below_min", text: "x" } }, { budget }), (e) => e instanceof MemoryGuardError && e.detail.code === "sample_below_min");
  assert.throws(() => preflightBaseline({ blockRows: 5e6, fetchEstRows: 5e6 }, { budget }), (e) => e.detail.code === "over_budget");
  assert.equal(preflightBaseline({ blockRows: 1e5, fetchEstRows: 1e5 }, { budget }).verdict, "ok");
  const wd = new Watchdog({ budget, kind: "baseline", plan: { blockRows: 4e5, fetchEstRows: 4e5 } });
  assert.equal(wd.abortBytes, budget.bytes, "a baseline stops at 1.00 of the budget");
  assert.equal(new Watchdog({ budget }).abortBytes, budget.bytes * 1.15, "detect keeps 1.15");
  assert.throws(() => { wd.revise(3); wd.rows(1000, 1000 * 500, "fetch"); }, MemoryGuardError);
});

test("state format 3: a sampled state needs its block; format 2 stays", async () => {
  const s = VEC.sampling.ok[0];
  const meta = (m) => ({ format: 2, ...m });
  const ok = async (m) => { try { await validateState({ "state.json": new TextEncoder().encode(JSON.stringify(m)) }); return true; } catch (e) { return e.message; } };
  assert.equal(await ok(meta({})), true);
  assert.equal(await ok(meta({ format: 3, sampling: s })), true);
  assert.notEqual(await ok(meta({ format: 3 })), true);
  assert.notEqual(await ok(meta({ sampling: s })), true, "a block needs format 3");
  assert.notEqual(await ok(meta({ format: 3, sampling: { ...s, v: 2 } })), true);
  assert.notEqual(await ok(meta({ format: 4 })), true);
});

const clientFor = (m) => new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 5, pollMs: 5, pollMaxMs: 20 });

test("mock Splunk: a sampled baseline within the budget, the clause cuts the transfer, k re-plans once", async () => {
  // 0.1.9 stage C (R27): unique references, so the sliced build (whose Row budget maximum is
  // the sliced model's) runs without the join-span fallback to the one-shot (that path re-plans
  // within the one-shot maximum: test/cache.test.mjs and sliced_mock)
  const m = await startMock({ events: 200_000, k: 10, kprobeK: 1, burstS: 1200, uniqueRefs: true, user: { name: "admin", roles: ["admin"] } });
  try {
    const eng = new EngineSession();
    eng.memEnv = { budgetGB: 0.5 };
    const src = new SplunkSource({ client: clientFor(m) });
    const warns = [];
    const sum = await eng.buildBaseline({ plan: { earliest: m.week.t0, latest: m.week.t0 + 7 * DAY }, name: "b" },
      { source: src, step: (e) => { if (e.warn) warns.push(e.warn.code); } });
    assert.ok(sum.replanned, "the probe's k = 1 was re-planned with the measured k");
    assert.ok(warns.includes("k_replanned"));
    // 0.1.9 (design 5.4): the mock's sessions are short (about 20 rows each, the model assumes
    // 30): after 10 % of the cells the finalize projection is over 0.5 GB, so the build re-plans
    // once within the budget, from the cached census
    assert.ok(warns.includes("sessions_replanned"), warns.join(","));
    assert.ok(sum.replanned?.rowsPerSession > 0 && sum.replanned.rowsPerSession < 30, JSON.stringify(sum.replanned));
    const s = sum.sampling;
    assert.ok(s && s.fraction_bp >= s.min_bp, JSON.stringify(s));
    assert.ok(m.stats.pushdown > 0, "the window clause was sent");
    assert.ok(m.stats.irRowsSent < 0.5 * m.week.totalRows);
    assert.equal(eng.state.sampling.fraction_bp, s.fraction_bp);
    // R6: no Append onto a sample
    await assert.rejects(eng.buildBaseline({ plan: { earliest: m.week.t0, latest: m.week.t0 + DAY }, mode: "append" }, { source: src }), (e) => e.detail?.code === "append_sampled");
  } finally { await m.close(); }
});
