// 0.1.9 stage B (design 6.2-6.5, 6.9, 16.2; review R7, R28): the sliced build through the
// Splunk path (mock splunkd): the cell plan, sub-cells, the plan at two budgets, the engine's
// sliced build against the one-shot over the same plan (with lost jobs and resets, with a
// sampled tile plan), and the one-shot fallback when references recur across the week.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makePlan, cellPlan, censusModel, BB } from "../src/ingest/plan.js";
import { SplunkClient } from "../src/ingest/rest.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { EngineSession } from "../src/engine/index.js";
import { stateDigests } from "../src/engine/statedigest.js";
import { startMock } from "./mock/mocksplunk.mjs";

const HOUR = 3600, DAY = 86400, CELL = BB.sliced.cell_s;
const T0 = Date.UTC(2026, 11, 7) / 1000;
const clientFor = (m, o = {}) => new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 5, pollMs: 5, pollMaxMs: 20, ...o });
const flat = (days, c) => Array.from({ length: days * 24 }, (_, i) => [T0 + i * HOUR, c]);

test("cellPlan: the grid, pieces of sampled tiles, sub-cells of a hot cell by the census alone (R7), empty cells planned (R28)", () => {
  const census = flat(2, 1000);
  census[30][1] = 2_000_000;                 // one hot hour in the second day's 06:00 cell
  const model = censusModel({ census });
  const cells = cellPlan([[T0 + 3 * HOUR, T0 + 2 * DAY - HOUR]], model);
  assert.equal(cells[0].s0, T0 + 3 * HOUR);
  assert.equal(cells.at(-1).s1, T0 + 2 * DAY - HOUR);
  for (let i = 1; i < cells.length; i++) assert.equal(cells[i].s0, cells[i - 1].s1);
  const hot = cells.filter((c) => c.sub);
  assert.ok(hot.length >= 2 && hot.every((c) => c.sub[0] === hot[0].sub[0] && c.sub[0] >= HOUR && c.estRows <= BB.sliced.cell_rows_ref + 1000 || c.sub[0] === HOUR),
    JSON.stringify(hot.map((c) => c.sub)));
  assert.ok(cells.filter((c) => !c.sub).every((c) => (c.s0 - T0) % CELL === 0 || c.s0 === T0 + 3 * HOUR));
  // sampled tiles: a 12 h tile is two cells, smaller tiles pieces of one cell
  const tiles = [[T0, T0 + 12 * HOUR], [T0 + 14 * HOUR, T0 + 15 * HOUR], [T0 + 16 * HOUR, T0 + 17 * HOUR]];
  const tc = cellPlan(tiles, censusModel({ census: flat(1, 10) }));
  assert.deepEqual(tc.map((c) => c.pieces), [[[T0, T0 + CELL]], [[T0 + CELL, T0 + 2 * CELL]], [[T0 + 14 * HOUR, T0 + 15 * HOUR], [T0 + 16 * HOUR, T0 + 17 * HOUR]]]);
  // a cell without census is still a cell
  const gap = cellPlan([[T0, T0 + DAY]], censusModel({ census: flat(1, 1000).filter(([t]) => t < T0 + 6 * HOUR || t >= T0 + 12 * HOUR) }));
  assert.equal(gap.length, 4);
  assert.equal(gap[1].estRows, 0);
});

test("makePlan: every edge-padded baseline plan has cells; the same cells and slices at two budgets (R7); the plan key names the cells", () => {
  const census = flat(7, 3000);
  const at = (rowsMax) => makePlan({ purpose: "baseline", earliest: T0, latest: T0 + 7 * DAY, extras: true, rowsMax },
    { census, xcensus: flat(7, 50), pad: 3600, edgePad: true });
  const a = at(1_400_000), b = at(2_800_000);
  assert.equal(a.build, "sliced");
  assert.equal(a.cells.length, 28);
  assert.deepEqual(a.cells, b.cells);
  assert.deepEqual(a.slices, b.slices);
  assert.ok(a.slices.every((s) => Number.isInteger(s.cell) && s.edgePad && s.window[0] === a.cells[s.cell].s0));
  // plan order: cell, then web before extras, then time
  let last = [-1, 0, -Infinity];
  for (const s of a.slices) {
    const k = [s.cell, s.kind === "web" ? 0 : 1, s.earliest];
    assert.ok(k[0] > last[0] || (k[0] === last[0] && (k[1] > last[1] || (k[1] === last[1] && k[2] >= last[2]))), s.id);
    last = k;
  }
  assert.ok(a.slices.filter((s) => s.kind === "web").every((s) => s.pushdown), "the window clause on every baseline cell (D2)");
  const legacy = makePlan({ purpose: "baseline", earliest: T0, latest: T0 + 7 * DAY, extras: true }, { census, pad: 3600, edgePad: true, cells: false });
  assert.equal(legacy.cells, undefined);
  assert.notEqual(legacy.id, a.id);
  // a live plan never has cells
  assert.equal(makePlan({ purpose: "live", earliest: T0, latest: T0 + DAY }, { census, pad: 3600, edgePad: true }).cells, undefined);
});

async function twoBuilds(m, window, { pageSize = 5000, budgetGB = null } = {}) {
  const src = () => new SplunkSource({ client: clientFor(m, { pageSize }) });
  const one = async (sliced, planned = null) => {
    const eng = new EngineSession();
    eng.sliced = sliced;
    if (budgetGB) eng.memEnv = { budgetGB };
    // 0.1.9 stage C (R27): the one-shot reference builds the sliced build's own plan (the two
    // modes have different Row budget maxima), without the memory guard
    if (planned) eng.memGuard = false;
    const warns = [];
    const sum = await eng.buildBaseline({ plan: planned || { earliest: window[0], latest: window[1] }, name: "b" }, { source: src(), step: (e) => { if (e.warn) warns.push(e.warn.code); } });
    return { eng, sum, warns, digest: JSON.stringify(stateDigests(eng.state)), plan: eng.lastFetch.plan, facts: eng.lastSliced };
  };
  const a = await one(true);
  return [a, await one(false, a.plan)];
}

test("mock Splunk: the sliced build = the one-shot over the same plan, with lost jobs and connection resets", { timeout: 600_000 }, async () => {
  const m = await startMock({ events: 120_000, uniqueRefs: true, faults: { kill: 2, reset: 0.02 }, user: { name: "admin", roles: ["admin"] } });
  try {
    const [s, o] = await twoBuilds(m, [m.week.t0 + 3 * HOUR, m.week.t0 + 2 * DAY + 5 * HOUR]);
    assert.equal(s.plan.build, "sliced");
    assert.equal(s.facts.fallback, null);
    assert.equal(s.facts.built, s.plan.cells.length);
    assert.equal(s.facts.restarts, 0);
    assert.ok(s.facts.carriedJoinGroups > 0 && s.facts.records > 10000);
    assert.equal(o.facts, null, "the one-shot");
    assert.equal(s.sum.rows, o.sum.rows);
    assert.equal(s.digest, o.digest, "the state digest");
    assert.ok(m.stats.killed >= 1);
    assert.deepEqual(m.leftJobs(), []);
    // the execution facts hold numbers only
    assert.ok(Object.values(s.facts).every((v) => v === null || typeof v === "number"), JSON.stringify(s.facts));
  } finally { await m.close(); }
});

test("mock Splunk: references that recur all week (the template rows) restart, then fall back to the one-shot: the same state", { timeout: 600_000 }, async () => {
  const m = await startMock({ events: 60_000, user: { name: "admin", roles: ["admin"] } });
  try {
    const [s, o] = await twoBuilds(m, [m.week.t0, m.week.t0 + DAY]);
    assert.ok(s.warns.includes("join_span_oneshot"), s.warns.join());
    assert.ok(s.facts.fallback === "join_span" || s.facts.fallback === "join_pinned", JSON.stringify(s.facts));
    assert.equal(s.digest, o.digest);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});

test("mock Splunk: a sampled tile plan composes with the cells (design 6.9): sliced = one-shot, the sampling block unchanged", { timeout: 600_000 }, async () => {
  const m = await startMock({ events: 200_000, k: 10, kprobeK: 10, burstS: 1200, uniqueRefs: true, user: { name: "admin", roles: ["admin"] } });
  try {
    const [s, o] = await twoBuilds(m, [m.week.t0, m.week.t0 + 7 * DAY], { budgetGB: 0.5 });
    assert.ok(s.sum.sampling && s.sum.sampling.fraction_bp >= s.sum.sampling.min_bp, JSON.stringify(s.sum.sampling));
    assert.deepEqual(s.sum.sampling, o.sum.sampling);
    assert.equal(s.plan.build, "sliced");
    assert.ok(s.plan.cells.some((c) => c.pieces.length >= 1));
    assert.equal(s.facts.fallback, null);
    assert.equal(s.digest, o.digest);
  } finally { await m.close(); }
});

test("mock Splunk: a row that recurs 1 h after its join group was closed restarts the build once with the key sticky; the same state as the one-shot", { timeout: 600_000 }, async () => {
  const m = await startMock({ events: 60_000, uniqueRefs: true, user: { name: "admin", roles: ["admin"] } });
  try {
    const w = m.week;
    // a Front Door row at about 05:20 (joined in the 00-06 cell) repeated at about 06:20
    const afdAt = (t) => {
      const h = Math.floor((t - w.t0) / HOUR);
      for (let i = Math.floor(w.count[h] / 3); i < w.count[h]; i++) {
        const r = w.row(h, i, 0);
        if (r.text.startsWith("afd,") && r.text.includes("-u" + r.gid)) return r.gid;
      }
      throw new Error("no afd row");
    };
    const g1 = afdAt(w.t0 + 5 * HOUR), g2 = afdAt(w.t0 + 6 * HOUR);
    w.aliasRefs = new Map([[g2, g1]]);
    const [s, o] = await twoBuilds(m, [w.t0, w.t0 + DAY]);
    assert.equal(s.facts.fallback, null, JSON.stringify(s.facts));
    assert.equal(s.facts.restarts, 1);
    assert.ok(!s.warns.includes("join_span_oneshot"));
    assert.equal(s.digest, o.digest);
    assert.equal(s.sum.rows, o.sum.rows);
    assert.deepEqual(m.leftJobs(), []);
  } finally { await m.close(); }
});
