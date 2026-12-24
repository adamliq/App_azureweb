// O2 (splunk/PERFORMANCE.md "Memory guard"): recordOf with an Interner gives the same records as
// without one (only string identity changes: text cells are flat copies, repeated values shared),
// on the demo IR; a slot whose values hardly repeat switches to copying; the table stays bounded.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { RecordReader, Interner, flatCopy } from "../src/engine/records.js";
import { canonical } from "../src/engine/pyjson.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");

const read = (text, opts) => {
  const out = [];
  const rr = new RecordReader((r) => out.push(r), { slices: true, ...opts });
  for (let i = 0; i < text.length; i += 4096) rr.push(text.slice(i, i + 4096));
  rr.end();
  return out;
};

test("Interner: the demo IR reads to the same records with and without the string table", () => {
  for (const f of ["baseline.wpir.csv.gz", "baseline_extras.wpir.csv.gz", "live.wpir.csv.gz", "live_extras.wpir.csv.gz"]) {
    const p = join(DEMO, f);
    if (!existsSync(p)) continue;
    const text = gunzipSync(readFileSync(p)).toString("utf8");
    const a = read(text, { interner: null }), b = read(text, {}), it = new Interner(64);
    const c = read(text, { interner: it });
    assert.equal(b.length, a.length);
    assert.equal(canonical(b), canonical(a), f);
    assert.equal(canonical(c), canonical(a), `${f}, a 64-entry table`);
    assert.ok(it.map.size <= 64);
  }
});

test("Interner: repeated values share one copy, rare ones switch the slot to copying", () => {
  const it = new Interner();
  const long = (i) => `https://host.example.com/path/${i}`;
  const parent = (s) => `${"x".repeat(100)},${s},`.split(",")[1];      // a slice of a longer text
  const a = it.cell(0, parent(long(1))), b = it.cell(0, parent(long(1)));
  assert.equal(a, long(1));
  assert.ok(Object.is(a, b) || a === b);
  assert.equal(it.cell(0, "short"), "short");
  for (let i = 0; i < 600; i++) assert.equal(it.cell(1, parent(long(i + 10))), long(i + 10));
  assert.equal(it.copy[1], 1, "mostly new values: the slot copies");
  assert.equal(it.copy[0], 0);
  assert.equal(flatCopy("\ud800x\udc00y"), "\ud800x\udc00y");
});
