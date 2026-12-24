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
