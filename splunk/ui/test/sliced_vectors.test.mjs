// 0.1.9 stage D (design 15): the Python twin (webprint/sliced.py) and the browser compute the same
// key hashes, seq0, J, cells and partial keys (generated/vectors.json "sliced", written by
// python -m webprint.jsexport).
import { test } from "node:test";
import assert from "node:assert/strict";
import VEC from "../src/engine/generated/vectors.json" with { type: "json" };
import { Config } from "../src/engine/config.js";
import * as S from "../src/engine/sliced.js";
import { cellPlan } from "../src/ingest/plan.js";
import { partialKeyBase, partialKey } from "../src/engine/partials.js";

const V = VEC.sliced;

test("h64, seq0 and J equal the Python twin", () => {
  for (const [k, h] of V.h64) assert.equal(S.h64(k), h, JSON.stringify(k).slice(0, 40));
  for (const [s0, q] of V.seq0) assert.equal(S.seq0Of(s0), q, String(s0));
  for (const [ttl, j] of V.join_carry_s) assert.equal(S.joinCarryS({ join_ttl: ttl }), j, String(ttl));
});

test("the cells of blocks with a census (cellPlan = sliced.cells_of)", () => {
  for (const c of V.cells) {
    const rows = (a, b) => { let n = 0; for (const [h, m] of c.hours) { const lo = Math.max(a, h), hi = Math.min(b, h + 3600); if (hi > lo) n += m * (hi - lo) / 3600; } return n; };
    const got = cellPlan(c.blocks, { rows, fineOk: c.fine }, c.ref === null ? {} : { cellRowsRef: c.ref });
    assert.deepEqual(got, c.cells);
  }
});

test("partial keys (partialKeyBase, partialKey = sliced.partial_key_base, partial_key)", () => {
  for (const c of V.partial_key) {
    const cfg = Config.fromDict(c.cfg);
    cfg.partitions = c.partitions; cfg.join_shards = c.join_shards;
    assert.equal(partialKey(partialKeyBase(cfg, { J: c.J, pad: c.pad, src: c.src }), c.cell), c.key);
  }
});
