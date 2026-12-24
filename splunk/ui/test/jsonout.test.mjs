// Streamed exports (O-EXP, O1; splunk/PERFORMANCE.md "Memory guard"): the chunked writers give
// exactly the bytes of the one-string forms they replace. stringifyChunks = JSON.stringify(v,
// null, indent), jsonlTo = map(JSON.stringify).join("\n") + "\n", dumpsChunks/canonicalChunks
// joined = dumps/canonical, Sha256 incremental = one-shot, on fixtures and random values.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { stringifyChunks, stringifyTo, jsonlTo, TextSink, utf8Length } from "../src/engine/jsonout.js";
import { dumps, dumpsChunks, canonical, canonicalChunks, PyFloat } from "../src/engine/pyjson.js";
import { Sha256, sha256Hex } from "../src/engine/hash.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const enc = new TextEncoder();
const hex = (b) => createHash("sha256").update(b).digest("hex");

// a small deterministic PRNG (mulberry32)
function rng(seed) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
const STRS = ["", "a", "é", "\u2028", "\n\t\"\\", "\ud83d\ude00", "\ud800", "x\udc00y", "κόσμε", "</script>", "\u0000\u001f"];
function rand(r, depth = 0) {
  const k = Math.floor(r() * (depth > 4 ? 6 : 12));
  switch (k) {
    case 0: return null;
    case 1: return r() < 0.5;
    case 2: return Math.floor((r() - 0.5) * 1e6);
    case 3: return [NaN, Infinity, -0, 1e21, 1.5e-7, 0.1 + 0.2][Math.floor(r() * 6)];
    case 4: return STRS[Math.floor(r() * STRS.length)] + String(Math.floor(r() * 100));
    case 5: return [undefined, () => 1, Symbol("s")][Math.floor(r() * 3)];
    case 6: case 7: { const n = Math.floor(r() * (r() < 0.2 ? 40 : 5)); return Array.from({ length: n }, () => rand(r, depth + 1)); }
    case 8: return new Map([["a", 1]]);
    case 9: return { toJSON: (key) => `k:${key}` };
    case 10: return [new Date(Math.floor(r() * 1e12)), new Number(3), new String("s"), new Boolean(false), Uint8Array.of(1, 2)][Math.floor(r() * 5)];
    default: {
      const o = {}, n = Math.floor(r() * (r() < 0.2 ? 80 : 6));
      for (let i = 0; i < n; i++) o[r() < 0.1 ? String(i) : `${STRS[i % STRS.length]}k${i}`] = rand(r, depth + 1);
      return o;
    }
  }
}
const joined = (v, indent) => { const parts = []; stringifyChunks(v, indent, (s) => parts.push(s)); return parts.length ? parts.join("") : undefined; };

test("stringifyChunks: exactly JSON.stringify(v, null, indent) on random values", () => {
  const r = rng(7);
  for (let i = 0; i < 1500; i++) {
    const v = rand(r);
    for (const ind of [1, 0, 2, "\t"]) assert.equal(joined(v, ind), JSON.stringify(v, null, ind), `case ${i} indent ${JSON.stringify(ind)}`);
  }
});

test("stringifyChunks: edge cases (toJSON keys, empty containers, undefined members, nesting)", () => {
  const deep = []; let cur = deep;
  for (let i = 0; i < 40; i++) { const n = [i, { a: [], b: {} }]; cur.push(n, n.slice()); cur = n; }
  const cases = [undefined, null, 0, "s", [], {}, [undefined, () => 0], { a: undefined, b: () => 0, c: 1 }, { a: undefined },
    { d: new Date(0), m: new Map([[1, 2]]), s: new Set([1]), t: Float32Array.of(0.5, NaN) },
    { r: { toJSON(k) { return { key: k, inner: { toJSON: (k2) => k2 } }; } } },
    Array.from({ length: 50 }, (_, i) => ({ toJSON: (k) => [k, i] })), { toJSON: () => undefined }, deep,
    { big: Array.from({ length: 2000 }, (_, i) => ({ i, s: STRS[i % STRS.length], v: [i, i / 3, null] })) }];
  for (const v of cases) for (const ind of [1, 0, 3]) assert.equal(joined(v, ind), JSON.stringify(v, null, ind));
  const cyc = { a: [] }; cyc.a.push(cyc);
  assert.throws(() => joined(cyc, 1), TypeError);
  assert.throws(() => joined({ n: 1n }, 1), TypeError);
});

test("TextSink: Blob bytes, digest and length equal the whole text's, surrogate pairs split across pieces", async () => {
  const r = rng(11);
  for (let i = 0; i < 200; i++) {
    let s = "";
    for (let j = Math.floor(r() * 60); j > 0; j--) s += STRS[Math.floor(r() * STRS.length)];
    for (const chunkChars of [1, 2, 3, 7, 1 << 20]) {
      const sink = new TextSink({ blob: true, sha256: true, text: true, chunkChars });
      let at = 0;
      while (at < s.length) { const n = 1 + Math.floor(r() * 5); sink.write(s.slice(at, at + n)); at += n; }
      const o = sink.finish();
      const want = enc.encode(s);
      assert.equal(o.text, s);
      assert.equal(o.bytes, want.length);
      assert.equal(o.sha256, hex(want));
      assert.equal(Buffer.compare(Buffer.from(await o.blob.arrayBuffer()), Buffer.from(want)), 0);
      assert.equal(utf8Length(s), want.length);
    }
  }
});

test("Sha256: incremental updates give the one-shot digest", () => {
  const r = rng(3);
  for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 128, 1000, 70_000]) {
    const b = Uint8Array.from({ length: n }, () => Math.floor(r() * 256));
    const h = new Sha256();
    for (let at = 0; at < n;) { const k = Math.floor(r() * 150); h.update(b.subarray(at, at + k)); at += k; }
    assert.equal(h.hex(), hex(b));
    assert.equal(sha256Hex(b), hex(b));
  }
});

test("jsonlTo and stringifyTo: the JSONL and JSON export bytes", async () => {
  const r = rng(5);
  for (let i = 0; i < 50; i++) {
    const items = Array.from({ length: Math.floor(r() * 30) }, () => rand(r));
    const o = jsonlTo(items, { blob: true });
    const want = items.map((x) => JSON.stringify(x)).join("\n") + "\n";
    assert.equal(Buffer.from(await o.blob.arrayBuffer()).toString("utf8"), Buffer.from(enc.encode(want)).toString("utf8"));
    const v = { items, n: i };
    assert.equal(stringifyTo(v, 1, { text: true }).text, JSON.stringify(v, null, 1));
  }
});

test("dumpsChunks and canonicalChunks: joined, they are dumps and canonical", () => {
  const r = rng(9);
  const jsonable = (v) => JSON.parse(JSON.stringify(v) ?? "null");
  for (let i = 0; i < 300; i++) {
    const v = jsonable(rand(r));
    for (const o of [{}, { sortKeys: false }, { item: ", ", key: ": " }, { ensureAscii: true }, { canon: true }]) {
      const parts = [];
      dumpsChunks(v, o, (c) => parts.push(c));
      assert.equal(parts.join(""), dumps(v, o));
    }
    // (canonical() of a string parses it as JSON text first: wrap the value)
    const parts = [];
    canonicalChunks({ v }, (c) => parts.push(c));
    assert.equal(parts.join(""), canonical({ v }));
  }
  // over the fold (65 536 tokens): several chunks, the same text
  const big = { a: Array.from({ length: 100_000 }, (_, i) => [i, new PyFloat(i / 7), `s${i}`]), m: new Map([["z", 1], ["a", 2]]) };
  const parts = [];
  dumpsChunks(big, { canon: true }, (c) => parts.push(c));
  assert.ok(parts.length > 3);
  assert.equal(parts.join(""), dumps(big, { canon: true }));
  assert.equal(typeof dumps(big), "string");
});

test("the demo Python reports: streamed JSON, JSONL and canonical equal the one-string forms", async () => {
  for (const f of ["report.py.json.gz", "report.target.py.json.gz", "report.target_cold.py.json.gz"]) {
    const p = join(DEMO, f);
    if (!existsSync(p)) continue;
    const rep = JSON.parse(gunzipSync(readFileSync(p)).toString("utf8"));
    const want = JSON.stringify(rep, null, 1);
    const o = stringifyTo(rep, 1, { blob: true, sha256: true });
    assert.equal(o.sha256, hex(enc.encode(want)), f);
    assert.equal(o.blob.size, enc.encode(want).length);
    const parts = [];
    canonicalChunks(rep, (c) => parts.push(c));
    assert.equal(parts.join(""), canonical(rep), f);
    const items = rep.results || rep.anomalies;
    assert.equal(jsonlTo(items, { text: true }).text, items.map((x) => JSON.stringify(x)).join("\n") + "\n");
  }
});
