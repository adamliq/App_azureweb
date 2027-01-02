// 0.1.9 stage B (design 7.7): the build does not depend on the order records arrive in within
// a cell (Splunk's in-slice order differs between fetches of one cell: distributed search), nor
// on how the window is cut. seq only breaks ties among tuples with equal (key or group, entity,
// ts, id), which are duplicates of one event. 20 seeded cuttings and in-cell permutations of
// the agw demo, the demo and a synthetic week (its template rows repeat their ids and
// references at other times: the harshest case) give the file order's merged run and state.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { Config } from "../src/engine/config.js";
import { recordsOf } from "../src/engine/records.js";
import { PlanBuilder } from "../src/engine/plan.js";
import { aggToDict } from "../src/engine/aggregate.js";
import { canonical } from "../src/engine/pyjson.js";
import { buildBaseline } from "../src/engine/pipeline.js";
import { stateDigests } from "../src/engine/statedigest.js";
import * as S from "../src/engine/sliced.js";
import { Week, IR_HEADER } from "./mock/mocksplunk.mjs";
import "../src/engine/extras.js";
import "../src/engine/patternrun.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const AGW = join(DEMO, "agw");
const gz = (d, n) => gunzipSync(readFileSync(join(d, n))).toString("utf8");
const textsOf = (d) => JSON.parse(readFileSync(join(d, "manifest.json"), "utf8")).baseline.map((n) => gz(d, n));
const cfgOf = (d) => Config.fromDict(JSON.parse(readFileSync(join(d, "config.json"), "utf8")));
const runCanon = (run) => canonical({ aggs: [...run].map(aggToDict), episodes: run.episodes, sessions: run.sessions,
  requests: run.requests, window: run.window, signins: [...run.signins], sources: [...run.sources] });
const stateOf = (run, cfg) => { const st = buildBaseline(run, cfg); st.settle(); return JSON.stringify(stateDigests(st)); };

const mulberry = (s) => () => { s = (s + 0x6d2b79f5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
function shuffled(a, r) {
  const b = a.slice();
  for (let i = b.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [b[i], b[j]] = [b[j], b[i]]; }
  return b;
}
const CUTS = [21600, 10800, 3600, 1800, 900];

async function check(name, texts, cfgFn, seeds, { state = true } = {}) {
  const cfg0 = cfgFn();
  const pb = new PlanBuilder(cfg0, { purpose: "baseline" });
  for (const r of recordsOf(texts, { slices: true })) pb.add(r);
  const base = pb.finish();
  const want = runCanon(base);
  const wantState = state ? stateOf(base, cfg0) : null;
  for (const seed of seeds) {
    const r = mulberry(seed);
    const cellS = CUTS[seed % CUTS.length];
    const { cells, recs } = S.partitionIr(texts, { cellS });
    // each cell's records in a random order, as another fetch of the same slices may give them
    const perm = recs.map((l) => shuffled(l, r));
    const cfg1 = cfgFn();
    const one = new PlanBuilder(cfg1, { purpose: "baseline" });
    for (const l of perm) for (const x of l) one.add(x);
    const oneRun = one.finish();
    assert.equal(runCanon(oneRun), want, `${name} seed ${seed}: the one-shot over the permuted cells`);
    const cfg2 = cfgFn();
    const { run } = await S.buildSlicedRecords(cfg2, cells, perm);
    assert.equal(runCanon(run), want, `${name} seed ${seed} (${cellS} s cells): sliced`);
    if (state && seed === seeds[0]) assert.equal(stateOf(run, cfg2), wantState, `${name} seed ${seed}: the state digest`);
  }
}

test("order independence: the agw demo, 14 cuttings and permutations", { skip: !existsSync(join(AGW, "manifest.json")) }, async () => {
  await check("agw", textsOf(AGW), () => cfgOf(AGW), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
});

test("order independence: the demo, 3 cuttings and permutations", { skip: !existsSync(join(DEMO, "manifest.json")), timeout: 900_000 }, async () => {
  await check("demo", textsOf(DEMO), () => cfgOf(DEMO), [15, 16, 17]);
});

test("order independence: a synthetic 2-day week whose template rows repeat ids and references, 3 cuttings", { timeout: 900_000 }, async () => {
  const w = new Week({ events: Number(process.env.WP_ORDER_EVENTS || 60000), days: 2, skewMax: 900 });
  const { segs, rows } = w.segments(w.t0, w.t0 + 2 * 86400);
  const lines = [`#wp ${JSON.stringify({ ir: 4, kind: "web", window: [w.t0, w.t0 + 2 * 86400] })}`, IR_HEADER];
  for (const r of w.rows(segs, 0, rows)) lines.push(r.text);
  await check("week", [lines.join("\n") + "\n"], () => cfgOf(DEMO), [18, 19, 20], { state: false });
});
