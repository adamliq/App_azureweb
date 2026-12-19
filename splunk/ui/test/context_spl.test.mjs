// ingest/context_spl.js against webprint/context_spl.py: the shared vectors in
// tests/fixtures/ir/vectors.json "context" (tests/test_ir.py keeps them current). Every search
// text, error message and converted row must be byte-equal.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import * as S from "../src/ingest/context_spl.js";
import { CTX_NON_GLOBAL } from "../src/engine/target.js";

const here = dirname(fileURLToPath(import.meta.url));
const vec = JSON.parse(readFileSync(join(here, "..", "..", "..", "tests", "fixtures", "ir", "vectors.json"), "utf8")).context;
const js = (x) => JSON.stringify(x);

const FN = {
  notables_search: (a, kw) => S.notablesSearch(...a, kw),
  risk_search: (a, kw) => S.riskSearch(...a, kw),
  threat_activity_search: (a, kw) => S.threatActivitySearch(kw),
  ti_range_search: (a) => S.tiRangeSearch(...a),
  ti_noncanonical_search: () => S.tiNoncanonicalSearch(),
  ti_prepass_search: (a, kw) => S.tiPrepassSearch(...a, kw),
  ti_display_search: (a) => S.tiDisplaySearch(...a),
  canary_searches: (a) => S.canarySearches(...a),
  terms: (a) => S.terms(...a),
  split_scope: (a) => S.splitScope(...a),
  b16_buckets: (a) => S.b16Buckets(...a),
  probe_requests: (a) => S.probeRequests(...a),
};

test("every SPL builder call gives Python's exact text or error", () => {
  assert.ok(vec.calls.length >= 50);
  for (const c of vec.calls) {
    const f = FN[c.fn];
    assert.ok(f, c.fn);
    let got;
    try { got = { ok: f(c.args, c.kw) }; } catch (e) { got = { error: e.message }; }
    const want = "ok" in c ? { ok: c.ok } : { error: c.error };
    assert.equal(js(got), js(want), `${c.fn} ${js(c.args).slice(0, 200)} ${js(c.kw).slice(0, 200)}`);
  }
});

test("the injection corpus raises in JS too", () => {
  const bad = vec.calls.filter((c) => "error" in c);
  assert.ok(bad.length >= 18);
  for (const c of bad) assert.throws(() => FN[c.fn](c.args, c.kw));
  assert.ok(bad.some((c) => c.error === `search longer than ${S.CTX_SPL_MAX} bytes`));
});

test("macro plans, job messages and canary plans", () => {
  for (const [chain, mode, want] of vec.macro_plans) assert.equal(S.macroPlan(chain, mode), want, js(chain));
  for (const [m, failed, http, want] of vec.messages) assert.equal(js(S.classifyJob(m, failed, http)), js(want), js(m));
  for (const [p, w, wo, want] of vec.canary) assert.deepEqual(S.canaryPlan(p, w, wo), want);
});

test("result rows convert as Python's do; no owner name survives", () => {
  const [rows, user, want] = vec.conversions.notable_rows;
  const got = S.notableRows(rows, user);
  assert.equal(js(got), js(want));
  assert.ok(!js(got).includes("jdoe") && !js(got).includes("analyst1"));
  const [[pr, variant], wantP] = vec.conversions.prepass_split;
  assert.equal(js(S.prepassSplit(pr, variant)), js(wantP));
  const [chunk, wantT] = vec.conversions.truncated_ips;
  assert.equal(js(S.truncatedIps([{ wp_ip: chunk[0] }], chunk)), js(wantT));
});

test("constants equal Python's", () => {
  for (const [k, v] of Object.entries(vec.constants)) assert.equal(js(k === "CTX_NON_GLOBAL" ? CTX_NON_GLOBAL : S[k]), js(v), k);
});

test("macro chain helpers", () => {
  assert.equal(S.macroNext("`get_notable_index` | eval x=1"), "get_notable_index");
  assert.equal(S.macroNext("index=notable"), null);
  assert.equal(S.macroGet("notable"), "/servicesNS/-/webprint/configs/conf-macros/notable");
  assert.throws(() => S.macroGet("a/b"));
  assert.equal(S.firstSegment('index=notable "a|b" | x'), 'index=notable "a|b" ');
});

test("validate_input: hand-edited inputs read the same in both engines (review F7, CTX-SEC-2)", async () => {
  const C = await import("../src/engine/context.js");
  const plainJson = (x) => JSON.stringify(x);
  assert.ok(vec.validate_input.length >= 10);
  for (const [inp, want] of vec.validate_input) {
    let got;
    try { got = C.validateInput(inp).input; } catch (e) { got = { error: e.message }; }
    assert.equal(plainJson(got), plainJson(want), plainJson(inp).slice(0, 200));
    assert.ok(!plainJson(got).includes("alice"), "no name survives validation");
  }
});

test("prepassSplit: exact hits do not take guard-only slots; any cap reached marks the guard cut (review F2)", () => {
  const hit = (i) => ({ wp_pri: "0", wp_g: "1", wp_ip: `198.51.${i >> 8}.${i & 255}`, wp_total: "60000", n: "1", roles: "client", wp_r: [] });
  const g = (i) => ({ wp_pri: "3", wp_g: "1", wp_ip: `203.${i >> 16}.${(i >> 8) & 255}.${i & 255}`, n: "1" });
  const rows = (nh, ng) => [...Array.from({ length: nh }, (_, i) => hit(i)), ...Array.from({ length: ng }, (_, i) => g(i))];
  const a = S.prepassSplit(rows(2000, 50000), "C");
  assert.deepEqual([a.guard.rows.length, a.guard.truncated, a.guard.rows.filter((r) => r.wp_ip.startsWith("203.")).length], [52000, false, 50000]);
  assert.equal(S.prepassSplit(rows(2000, 50001), "C").guard.truncated, true);
  const b = S.prepassSplit(rows(20001, 10), "C");
  assert.deepEqual([b.guard.truncated, b.truncated.exact, b.exact.length], [true, true, 20000]);
  assert.equal(S.prepassSplit(rows(5, 5), "C").guard.truncated, false);
});
