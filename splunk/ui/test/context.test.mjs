// engine/context.js against webprint/context.py: the frozen parity vectors in
// tests/fixtures/context/vectors.json (design section 13) and the shared constants in
// generated/tables.json "context". Outputs compare as canonical JSON (Python's bytes).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import * as C from "../src/engine/context.js";
import * as S from "../src/ingest/context_spl.js";
import { ctxAddress, ctxRange, CTX_NON_GLOBAL } from "../src/engine/target.js";
import { canonical } from "../src/engine/pyjson.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..", "..", "..");
const vec = JSON.parse(readFileSync(join(ROOT, "tests", "fixtures", "context", "vectors.json"), "utf8"));
const tables = JSON.parse(readFileSync(join(here, "..", "src", "engine", "generated", "tables.json"), "utf8")).context;
const clone = (x) => JSON.parse(JSON.stringify(x));
const canon = (x) => (typeof x === "string" ? JSON.stringify(x) : canonical(x));

function runCase(input) {
  const inp = clone(input);
  try {
    const rep = clone(inp.report);
    C.attach(rep, inp.ctx_input, inp.cfg);
    const tl = inp.ctx_input ? C.threatList(inp.ctx_input, inp.cfg.threat_ips) : { list: [...inp.cfg.threat_ips], stats: null };
    const rows = {};
    for (const r of rep.ips.rows) if ("ctx" in r) rows[r.ip] = r.ctx;
    return { threat_ips: tl.list, threat_list_stats: tl.stats, context: rep.context ?? null, rows_ctx: rows };
  } catch (e) {
    return { error: e.message };
  }
}

test("vectors: frozen version and every case", () => {
  assert.equal(vec.version, 1);
  assert.ok(vec.cases.length >= 15);
  for (const c of vec.cases) assert.equal(canonical(runCase(c.input)), canonical(c.expected), c.name);
});

test("vectors: address, range, sanitise, weight, settings", () => {
  for (const [x, want] of vec.address) assert.equal(ctxAddress(x), want, JSON.stringify(x));
  for (const [x, ents, why] of vec.range) {
    const r = ctxRange(x, { 4: 16, 6: 32 });
    assert.deepEqual(r.why ? [null, r.why] : [r.ents.map((e) => e[0]), null], [ents, why], JSON.stringify(x));
  }
  for (const [x, cap, want] of vec.sanitise) assert.equal(C.clean(x, cap), want, JSON.stringify(x));
  for (const [x, want] of vec.weight) assert.equal(C.weight(JSON.parse(x)), want, x);
  for (const s of vec.settings) {
    const r = C.settingsFromDict(s.in);
    const got = { errors: r.errors, dropped: r.dropped, settings: Object.keys(r.errors).length ? null : r.settings };
    assert.equal(canonical(got), canonical({ errors: s.errors, dropped: s.dropped, settings: s.settings }), JSON.stringify(s.in));
  }
});

test("constants equal the frozen vectors and generated/tables.json", () => {
  for (const [k, v] of Object.entries(vec.constants)) assert.equal(canon(C[k]), canon(v), k);
  const js = { ...C, ...S, CTX_NON_GLOBAL };
  for (const [k, v] of Object.entries(tables)) {
    if (k === "DEFAULTS" || k === "RANGES") continue;
    assert.ok(k in js, k);
    assert.equal(canon(js[k]), canon(v), k);
  }
  assert.equal(canonical(C.DEFAULTS), canonical(tables.DEFAULTS));
  assert.equal(canonical(C.RANGES), canonical(tables.RANGES));
});

test("owner names never survive the input", () => {
  assert.equal(C.ownerClass("jdoe", "analyst1"), "assigned");
  assert.equal(C.ownerClass("analyst1", "analyst1"), "you");
  for (const u of ["unassigned", " Unassigned ", "", null]) assert.equal(C.ownerClass(u, "analyst1"), "unassigned");
});

test("validateInput keeps every frozen case's output (the vectors are in the 6.6 shape)", () => {
  for (const c of vec.cases) {
    if (!c.input.ctx_input || c.name === "scope_mismatch") continue;
    const v = JSON.parse(JSON.stringify(C.validateInput(clone(c.input.ctx_input)).input));
    assert.equal(canonical(runCase({ ...c.input, ctx_input: v })), canonical(c.expected), c.name);
  }
});
