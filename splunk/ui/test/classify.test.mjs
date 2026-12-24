// Classification twins against Python (generated/classify_vectors.json, written by
// `python -m webprint.jsexport`; DESIGN.md 13.14). Stage 2, the outcome basis: kill-chain stage
// basis, full_chain_observed / full_chain_inferred and confirmed_by (campaigns.kill_chain), the
// attack outcome of an anomaly (analyst.attack_outcome) and the axis of each heuristic risk factor.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { killChain } from "../src/engine/campaigns.js";
import { attackOutcome, heuristicAnalysis, heuristicRisk, signalAxis } from "../src/engine/analyst.js";
import { Config } from "../src/engine/config.js";

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(here, "..", "src", "engine", "generated", "classify_vectors.json"), "utf-8"));
const plain = (x) => JSON.parse(JSON.stringify(x));

test("classify vectors: kill-chain basis, observed / inferred full chain and confirmed_by equal Python's", () => {
  const cfg = new Config();
  assert.ok(V.kill_chain.length >= 60);
  for (const [i, c] of V.kill_chain.entries()) {
    const got = plain(killChain(c.web, c.events, c.success, cfg, c.missing));
    assert.deepEqual(got, c.out, `kill_chain case ${i}`);
    if (c.out.full_chain) assert.equal(c.out.full_chain_observed !== c.out.full_chain_inferred, true);
    else if (Object.keys(c.out).length) assert.equal(c.out.full_chain_observed || c.out.full_chain_inferred, false);
  }
});

test("classify vectors: attack outcome and risk-factor axes equal Python's; the axis changes no score", () => {
  const levels = new Set();
  for (const [i, c] of V.anomalies.entries()) {
    const out = plain(attackOutcome(c.anomaly));
    assert.deepEqual(out, c.outcome, `outcome case ${i}`);
    levels.add(out.level);
    const h = heuristicAnalysis(c.anomaly, "PATTERN");
    assert.deepEqual(plain(h.risk_factors), c.risk_factors, `risk factors case ${i}`);
    assert.equal(h.risk_score, c.risk_score);
    assert.equal(heuristicRisk(c.anomaly, "PATTERN"), c.risk_score);
    for (const f of h.risk_factors) assert.ok(f.axis === "attack" || f.axis === "execution");
    // an indicated outcome always says that a status code is not proof
    if (out.level === "indicated") assert.ok(out.missing[0].includes("not proof of exploitation"));
  }
  for (const l of ["attempted", "indicated", "confirmed", null]) assert.ok(levels.has(l), `level ${l} covered`);
});

test("signal axes: tempo and mutation are execution; a crawl is execution only without hostile content", () => {
  assert.equal(signalAxis("agentic_tempo", ["agentic_tempo"]), "execution");
  assert.equal(signalAxis("adaptive_mutation", []), "execution");
  assert.equal(signalAxis("agent_ua", ["agent_ua"]), "attack");
  assert.equal(signalAxis("machine_speed_crawl", ["machine_speed_crawl"]), "execution");
  assert.equal(signalAxis("machine_speed_crawl", ["machine_speed_crawl", "path_enumeration"]), "attack");
  assert.equal(signalAxis("stage_progression", ["stage_progression"]), "attack");
});

test("UI labels: FULL CHAIN carries its basis; every stage basis and outcome level has a label", async () => {
  const L = await import("../src/ui/labels.js");
  assert.equal(L.fullChainLabel({ full_chain: true, full_chain_observed: true }), "FULL CHAIN (observed)");
  assert.equal(L.fullChainLabel({ full_chain: true, full_chain_inferred: true }), "FULL CHAIN (web-inferred)");
  assert.equal(L.fullChainLabel({ full_chain: true }), "FULL CHAIN");             // a report from before the basis
  assert.equal(L.fullChainLabel({ full_chain_inferred: true }, true), "FULL (web-inferred)");
  for (const c of V.kill_chain) for (const b of Object.values(c.out.stage_basis || {})) assert.ok(L.BASIS_LABEL[b] && L.BASIS_NOTE[b], b);
  for (const l of ["attempted", "indicated", "confirmed"]) assert.ok(L.OUTCOME_LABEL[l], l);
});

// ------------------------------------------------------------- stage 3: execution metrics

import { SessionAcc, aggToDict, aggFromDict } from "../src/engine/aggregate.js";
import { viewOf } from "../src/engine/sessionize.js";
import { webRequest, replace } from "../src/engine/parser.js";
import { routeFamily } from "../src/engine/route.js";
import * as XM from "../src/engine/xmetrics.js";

const XV = JSON.parse(readFileSync(join(here, "..", "src", "engine", "generated", "xmetric_vectors.json"), "utf-8"));
/** Maps (and nested Maps) as plain objects, as json.dumps writes them */
const toPlain = (v) => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, toPlain(x)]))
  : Array.isArray(v) ? v.map(toPlain) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toPlain(x)])) : v);

function runStream(s) {
  const cfg = Config.fromDict(s.cfg);
  const [kind, entity, display, peers] = s.view;
  const v = viewOf(kind, entity, display, "", "", peers);
  const acc = new SessionAcc(v, s.requests[0][0], cfg);
  s.requests.forEach((row, i) => {
    const d = Object.fromEntries(XV.fields.map((f, j) => [f, row[j]]));
    d.path = d.route;
    d.id = `v${i}`;
    acc.add(replace(webRequest(), d), v);
  });
  return [acc.finish(), cfg];
}

test("execution metrics: every metric stream gives Python's xm and metrics (C.1-C.13)", () => {
  assert.ok(XV.streams.length >= 230);
  for (const s of XV.streams) {
    const [agg, cfg] = runStream(s);
    assert.deepEqual(toPlain(agg.xm), s.xm, `xm of ${s.name}`);
    assert.deepEqual(toPlain(XM.metrics(agg, cfg)), s.metrics, `metrics of ${s.name}`);
    // the aggregate's JSON form keeps xm, and a schema-1 aggregate reads with xm null
    const d = aggToDict(agg);
    assert.equal(d.v, 2);
    assert.deepEqual(toPlain(aggFromDict(JSON.parse(JSON.stringify(d))).xm), s.xm);
    delete d.xm;
    d.v = 1;
    assert.equal(aggFromDict(d).xm, null);
  }
});

test("execution metrics: hand-built edge cases hold their expected values", () => {
  const by = Object.fromEntries(XV.streams.map((s) => [s.name, s]));
  assert.equal(by.equal_second_1s.metrics.res, "1s");
  assert.equal(by.out_of_order.metrics.res, "ms");   // 8.5
  assert.equal(by.nine_gaps_cv_null.metrics.gap_cv, null);
  assert.notEqual(by.ten_gaps_cv.metrics.gap_cv, null);
  assert.equal(by.mean_zero.metrics.gap_cv, null);
  assert.equal(by.heap_at_cap.metrics.conc_max, 4);
  assert.equal(by.heap_at_cap.metrics.conc_sat, true);
  assert.equal(by.heap_end_equals_ts.metrics.conc_max, 1);   // half-open: an end at ts is popped
  assert.equal(by.latency_zero.metrics.conc_max, null);      // no latency: not measured
  assert.equal(by.deque_at_cap.metrics.r60_max, 8);
  assert.equal(by.deque_at_cap.metrics.r60_sat, true);
  assert.equal(by.gap_at_pause_and_idle.metrics.pauses, 3);    // gaps 30, 300, 1, 300: >= pause_s
  assert.equal(by.gap_at_pause_and_idle.metrics.idle_n, 2);
  assert.equal(by.tv_n4.metrics.rca_dep_max, null);
  assert.notEqual(by.tv_n5.metrics.rca_dep_max, null);
  assert.deepEqual(by.pause_beats_retry.xm.rm.slice(6, 12), [1, 2, 1, 0, 0, 0]);   // 403 row: stop, 2 pauses, 1 retry
  assert.equal(by.limit_abandon.metrics.post_limit, "abandon");
  assert.equal(by.limit_pause.metrics.post_limit, "pause");
  assert.equal(by.limit_slow.metrics.post_limit, "slow");
  assert.equal(by.limit_persist.metrics.post_limit, "persist");
  assert.equal(by.limit_challenge_pass.metrics.post_limit, "pass");
  assert.equal(by.limit_challenge_pass.metrics.limit_kind, "challenge");
  assert.equal(by.limit_block_continue.metrics.post_limit, "continue");
  assert.equal(by.recovery_two_classes.metrics.recover_classes, 3);   // 403, 5xx, 404 (/x/ family)
  assert.equal(by.recovery_ring_overflow.metrics.recover_classes, 0); // the failures left the ring
  assert.equal(by.waf_only_status_unknown.metrics.status_unknown_share, 1);
  assert.equal(by.params_cap.metrics.params_sat, true);
  assert.equal(by.params_cap.metrics.params_n, 256);
  assert.equal(by.browser_inconsistent.metrics.browser_inconsistent, true);
  assert.equal(by.browser_inconsistent.metrics.accounts_n, 2);
  assert.equal(by.empty_static_only.metrics.active_requests, 0);
  for (const [r, f] of Object.entries(XV.route_family)) assert.equal(routeFamily(r), f, r);
});

test("completeness and telemetry: tc weights, Front Door inputs, caps; field shares", () => {
  const met = { res: "ms", status_unknown_share: 0.0, lat_cov: 1.0, ja4_share: 1.0, baseline_ready: true };
  const all = XM.completeness(met, true, { referer: true, waf: true, bot: true });
  assert.equal(all.get("tc"), 1);
  assert.equal(all.get("cap"), null);
  const web = XM.completeness({ ...met, res: "1s", lat_cov: 0.5 }, true, {});
  assert.deepEqual(web.get("missing"), ["ms_ts", "latency", "referer", "waf", "bot_manager"]);
  assert.equal(web.get("tc"), 0.36);
  assert.equal(web.get("cap"), "low");
  const apim = XM.completeness({ ...met, res: "1s" }, false, {});
  assert.deepEqual(apim.get("missing"), ["ms_ts", "referer"]);
  assert.equal(apim.get("tc"), 0.57);
  assert.equal(apim.get("cap"), "medium");
  assert.deepEqual(toPlain(XM.completeness(null, true, {})).missing, ["older_aggregate"]);
  const t = toPlain(XM.telemetry({ f_requests: 4, f_latency: 3, f_status0: 1 }));
  assert.equal(t.fields.latency, 0.75);
  assert.equal(t.fields.status, 0.75);
  assert.ok(t.not_measurable.some((x) => x.id === "payload_contents"));
  assert.ok(t.recommend.includes("enable JA4 logging on Front Door Premium"));
});
