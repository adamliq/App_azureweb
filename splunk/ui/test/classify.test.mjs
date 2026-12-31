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

test("execution metrics: every metric stream gives Python's xm and metrics (C.1-C.13)", { skip: STAGE_B_PENDING }, () => {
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

// ------------------------------------------------------------- stage 4: the execution classifier

import * as CL from "../src/engine/classify.js";

const jsKw = (kw) => ({ tier: kw.tier, basis: kw.basis, outcome: kw.outcome, completeness: kw.completeness, cx: kw.cx,
  refererLogged: kw.referer_logged, clusterNets: kw.cluster_nets, tooling: kw.tooling, campaignAi: kw.campaign_ai,
  analyst: kw.analyst, ja4Common: kw.ja4_common });

test("classify rule vectors: labels, confidence, evidence, claims, statement and packed cell equal Python's", () => {
  const R = V.rules;
  assert.ok(R.cases.length >= 80, `${R.cases.length} rule cases`);
  const t = CL.tallyNew();
  for (const c of R.cases) {
    const cfg = new Config();
    Object.assign(cfg, c.cfg);
    const out = plain(CL.classify(c.features, c.signals, cfg, jsKw(c.kw)));
    assert.deepEqual(out, c.out, c.name);
    const tc = c.kw.completeness ? c.kw.completeness.tc : null;
    const v = CL.pack(out, tc);
    assert.equal(v, c.packed, `packed ${c.name}`);
    assert.deepEqual(CL.unpack(v), c.cell, `cell ${c.name}`);
    CL.tallyAdd(t, v);
  }
  assert.deepEqual(plain(CL.counts(t)), R.counts);
  for (const x of R.tiers) {
    assert.equal(CL.tierSignals(x.signals, x.att), x.tier_signals);
    assert.equal(CL.tierVerdict(x.verdict, x.signals), x.tier_verdict);
  }
  for (const x of R.llm) {
    const c = { execution: { ai: x.ai } };
    CL.llmClamp(c, x.summary);
    assert.equal(c.llm_note ?? null, x.note, x.summary);
  }
  for (const [x, want] of R.num) assert.equal(CL.num(x), want, String(x));
  // not in JSON: the Python twin gives the same (tests/test_classify.py)
  assert.equal(CL.num(Infinity), "inf");
  assert.equal(CL.num(-Infinity), "-inf");
  assert.equal(CL.num(NaN), "nan");
});

test("classify rule vectors: every primary, reason and confidence is covered; the hard rules hold", () => {
  const prim = new Set(), reasons = new Set(), conf = new Set();
  for (const c of V.rules.cases) {
    const ex = c.out.execution;
    prim.add(ex.primary);
    if (ex.unknown_reason) reasons.add(ex.unknown_reason);
    const labs = new Map(ex.labels.map((l) => [l.label, l.confidence]));
    for (const [l, cf] of labs) conf.add(`${l}:${cf}`);
    assert.notEqual(labs.get("interactive"), "high", c.name);
    assert.notEqual(labs.get("ai_suspected"), "high", c.name);
    if (labs.has("adaptive")) assert.ok(["medium", "high"].includes(labs.get("scripted")), c.name);
    if (ex.ai === "unconfirmed") assert.ok(c.out.statement.endsWith("AI involvement unconfirmed."), c.name);
    for (const cl of ex.claims) assert.equal(cl.note, "client-written; not attribution evidence");
  }
  for (const p of CL.RULES.primaries) assert.ok(prim.has(p), `primary ${p}`);
  for (const r of CL.RULES.unknown_reasons) assert.ok(reasons.has(r), `reason ${r}`);
  for (const x of ["interactive:low", "interactive:medium", "scripted:low", "scripted:medium", "scripted:high",
    "adaptive:low", "adaptive:medium", "adaptive:high", "ai_suspected:low", "ai_suspected:medium",
    "ai_confirmed:medium", "ai_confirmed:high"]) assert.ok(conf.has(x), x);
  const hi = V.rules.cases.find((c) => c.name === "statement adaptive high");
  assert.equal(hi.out.statement, "High-confidence automated attack with adaptive behaviour; AI involvement unconfirmed.");
});

test("UI labels: every execution primary, label and unknown reason has a label", async () => {
  const L = await import("../src/ui/labels.js");
  for (const p of CL.RULES.primaries) assert.ok(L.EXEC_LABEL[p], p);
  for (const r of CL.RULES.unknown_reasons) assert.ok(L.UNKNOWN_REASON_LABEL[r], r);
});

// ------------------------------------------------------------- stage 5: cross-session rollups

import * as RU from "../src/engine/rollup.js";
import { STAGE_B_PENDING } from "./_util.mjs";

test("rollup vectors: campaign classification (16 campaigns) equals Python's", () => {
  const cfg = new Config();
  const V5 = V.rollups;
  assert.equal(V5.campaigns.length, 16);
  const prim = new Set();
  for (const c of V5.campaigns) {
    const out = plain(RU.campaign(c.members, cfg, { tooling: c.tooling, killChain: c.kill_chain, cisa: c.cisa }));
    assert.deepEqual(out, c.out, c.name);
    prim.add(out.primary);
    // a campaign label never rests on client claims; AI tiers only from tooling or members
    if (out.ai === "confirmed") assert.ok(out.tooling.length > 0, c.name);
    if (!out.labels.some((l) => l.label === "ai_confirmed" || l.label === "ai_suspected")) {
      assert.ok(out.statement.endsWith("AI involvement unconfirmed."), c.name);
    }
    for (const l of out.labels) if (l.label === "interactive" || l.label === "ai_suspected") assert.notEqual(l.confidence, "high");
  }
  for (const p of ["adaptive", "scripted", "interactive", "mixed", "unknown", "ai_suspected", "ai_confirmed"]) assert.ok(prim.has(p), p);
});

test("rollup vectors: Threat IPs rows, series, tooling union equal Python's", { skip: STAGE_B_PENDING }, () => {
  const cfg = new Config();
  const V5 = V.rollups;
  for (const [i, a] of V5.addresses.entries()) assert.deepEqual(plain(RU.address(a.sessions, cfg)), a.out, `address ${i}`);
  const S = RU.seriesNew(V5.series.window);
  for (const [st, rq, v] of V5.series.items) RU.seriesAdd(S, st, rq, v);
  assert.deepEqual(plain(RU.seriesOut(S)), V5.series.out);
  const m = V5.series.moved;
  const S2 = RU.seriesOf(JSON.parse(JSON.stringify(V5.series.out)));
  RU.seriesAdd(S2, m.start, m.requests, m.old, -1);
  RU.seriesAdd(S2, m.start, m.requests, m.new, 1);
  assert.deepEqual(plain(RU.seriesOut(S2)), m.out);
  const T = (x) => JSON.parse(JSON.stringify(x));
  const tl = V5.tooling_union;
  assert.equal(tl.length, 4);
  const ev = { ts: 1797206400.0, source: "mde_proc", confidence: "strong", device: "web01" };
  const got = [RU.toolingOfEvent(ev, { categories: { hash: 2, ua: 1 }, ids: ["c261455:CISA-008", "c261455:CISA-004", "c261455:CISA-001", "c261455:CISA-002"] }),
    RU.toolingOfEvent({ ...ev, confidence: "weak" }, { categories: { file: 1 }, ids: ["c261455:CISA-009"] }),
    RU.toolingOfEvent(ev, { categories: { ua: 1 }, ids: ["c261455:CISA-004"] }),
    RU.toolingOfEvent({ ...ev, source: "afd" }, { categories: { hash: 1 }, ids: [] })];
  assert.deepEqual(T(got), V5.tooling_events);
  // the union is order-free and keeps the first of equal entries
  const H = V5.tooling_union.find((x) => x.cats[0] === "hash" && x.join === "high");
  assert.deepEqual(T(RU.toolingUnion(V5.tooling_union.slice().reverse(), [H])), V5.tooling_union);
});
