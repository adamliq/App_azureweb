// The py*.js helpers against Python (DESIGN.md 5.4): every vector in
// src/engine/generated/vectors.json, written by `python -m webprint.jsexport` from Python itself
// (repr and round of floats, `:.Nf`, code-point string order, int() and float() of strings,
// random.Random, and the float sums whose order matters).
import { test } from "node:test";
import assert from "node:assert/strict";
import V from "../src/engine/generated/vectors.json" with { type: "json" };
import { fixed, fromHex, fsum, pyRound, pySum, reprFloat } from "../src/engine/pyfmt.js";
import { cmpStr, pyFloat, pyInt } from "../src/engine/pystr.js";
import { PyRandom } from "../src/engine/pyrandom.js";
import { npSum, pairwiseSum } from "../src/engine/archetypes.js";

/** A comparable form of a float that keeps -0 apart from 0 */
const hexOf = (x) => (Object.is(x, -0) ? "-0" : String(x));

test("repr, round(x, 3), round(x, 6), :.2f and :.0f equal Python's for every vector", () => {
  assert.ok(V.floats.length > 400);
  for (const f of V.floats) {
    const x = fromHex(f.x);
    assert.equal(reprFloat(x), f.repr, `repr ${f.x}`);
    assert.equal(reprFloat(pyRound(x, 3)), f.r3, `round3 ${f.x}`);
    assert.equal(reprFloat(pyRound(x, 6)), f.r6, `round6 ${f.x}`);
    assert.equal(fixed(x, 2), f.f2, `f2 ${f.x}`);
    assert.equal(fixed(x, 0), f.f0, `f0 ${f.x}`);
  }
});

test("strings sort in Python's code-point order", () => {
  const idx = V.strings.map((_, i) => i).sort((a, b) => cmpStr(V.strings[a], V.strings[b]));
  assert.deepEqual(idx, V.string_order);
});

test("int() and float() of strings", () => {
  for (const [s, want] of V.ints) assert.equal(pyInt(s), want, `int(${JSON.stringify(s)})`);
  for (const [s, want] of V.floats_in) {
    const got = pyFloat(s);
    if (want === null) assert.equal(got, null, `float(${JSON.stringify(s)})`);
    else if (want === "nan") assert.ok(Number.isNaN(got));
    else assert.equal(hexOf(got), hexOf(fromHex(want)), `float(${JSON.stringify(s)})`);
  }
});

test("random.Random(seed): random(), randrange() and sample() follow CPython", () => {
  const r = new PyRandom(V.random.seed);
  for (const h of V.random.random) assert.equal(r.random(), fromHex(h));
  for (const n of V.random.randbelow) assert.equal(r.randrange(1000), n);
  assert.deepEqual(r.sampleRange(100, 10), V.random.sample);
});

test("sum(), math.fsum(), np.sum() and np.add.reduceat() sum in Python's order", () => {
  assert.ok(V.sums.length >= 10);
  for (const d of V.sums) {
    const xs = d.xs.map(fromHex);
    const n = xs.length;
    assert.equal(hexOf(pySum(xs)), hexOf(fromHex(d.sum)), `sum n=${n}`);
    assert.equal(hexOf(fsum(xs)), hexOf(fromHex(d.fsum)), `fsum n=${n}`);
    if (d.np_sum) {
      const a = Float64Array.from(xs);
      assert.equal(hexOf(npSum(a)), hexOf(fromHex(d.np_sum)), `np.sum n=${n}`);
      assert.equal(hexOf(a[0] + pairwiseSum(a, 1, n - 1)), hexOf(fromHex(d.np_reduceat)), `reduceat n=${n}`);
    }
  }
});
