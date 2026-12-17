// The performance changes of splunk/PERFORMANCE.md keep every result: streaming ingest (records
// pushed in pieces split anywhere, MAP fed one record at a time, the IR diagnostics counted in the
// same pass) equals the whole-text path; the object shapes V8 keeps fast have the Python field
// order; the hash fast paths equal the reference; the fused link fold equals the candidate lists.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gunzipSync, crc32 as zcrc32 } from "node:zlib";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { recordsOf, RecordReader } from "../src/engine/records.js";
import { runPlan, PlanBuilder } from "../src/engine/plan.js";
import { Config } from "../src/engine/config.js";
import { aggToDict } from "../src/engine/aggregate.js";
import { canonical } from "../src/engine/pyjson.js";
import { fileTextPieces, irDiagnostics, IrDiag } from "../src/engine/index.js";
import { webRequest, WEB_FIELDS } from "../src/engine/parser.js";
import { wafHit, WAF_HIT_FIELDS } from "../src/engine/waf.js";
import { crc, sha1Hex, utf8 } from "../src/engine/hash.js";
import { linkIndex, cpuCandidates, foldLinks, linkPass } from "../src/vdb/links.js";
import "../src/engine/extras.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const raw = (n) => readFileSync(join(DEMO, n));
const text = (n) => gunzipSync(raw(n)).toString("utf8");

/** a seeded generator of piece lengths (1 byte to 64 KiB) */
function* pieces(s, seed = 7) {
  let x = seed, i = 0;
  while (i < s.length) {
    x = (x * 1103515245 + 12345) >>> 0;
    const n = 1 + (x % (x & 1 ? 65536 : 97));
    yield s.slice(i, i + n);
    i += n;
  }
}

test("RecordReader over pieces split anywhere = recordsOf over the whole text", () => {
  for (const name of ["live.wpir.csv.gz", "live_extras.wpir.csv.gz"]) {
    const t = text(name);
    const want = recordsOf([t]);
    const got = [];
    const rr = new RecordReader((r) => got.push(r));
    for (const p of pieces(t)) rr.push(p);
    rr.end();
    assert.equal(got.length, want.length, name);
    assert.equal(canonical(got), canonical(want), name);
  }
});

test("PlanBuilder fed record by record, finished with yields = runPlan", async () => {
  const cfg = Config.fromDict(JSON.parse(raw("config.json").toString("utf8")));
  const recs = recordsOf([text("live.wpir.csv.gz"), text("live_extras.wpir.csv.gz")]);
  const want = runPlan(recs, cfg, { purpose: "detect" });
  const pb = new PlanBuilder(cfg, { purpose: "detect" });
  for (const r of recs) pb.add(r);
  assert.equal(pb.records, recs.length);
  let ticks = 0;
  const got = await pb.finishAsync(async () => { ticks++; });
  assert.ok(ticks > cfg.partitions, "yields between join shards and partitions");
  assert.equal(got.sessions, want.sessions);
  assert.equal(canonical([...got].map(aggToDict)), canonical([...want].map(aggToDict)));
  assert.equal(canonical(got.parse_stats), canonical(want.parse_stats));
  assert.equal(canonical(got.episodes), canonical(want.episodes));
  await assert.rejects(() => pb.finishAsync(async () => {}), /twice/);
});

test("streamed gzip pieces and IrDiag = whole text and irDiagnostics", async () => {
  const names = ["baseline.wpir.csv.gz", "baseline_extras.wpir.csv.gz"];
  const diag = new IrDiag();
  const texts = [];
  for (const n of names) {
    const b = raw(n);
    let t = "";
    const r = new RecordReader(() => {}, { onRow: (row) => diag.row(row) });
    for await (const p of fileTextPieces(b.buffer.slice(b.byteOffset, b.byteOffset + b.length))) { t += p; r.push(p); }
    r.end();
    assert.equal(t, text(n), `${n}: the streamed text is the gunzipped file`);
    texts.push(t);
  }
  assert.deepEqual(diag.result(), irDiagnostics(texts));
});

test("WebRequest and WafHit keep the Python field order (one object literal each)", () => {
  assert.deepEqual(Object.keys(webRequest()), ["kind", ...WEB_FIELDS]);
  assert.deepEqual(Object.keys(wafHit()), ["kind", ...WAF_HIT_FIELDS]);
  const r = webRequest("id", "afd", 1.5);
  assert.equal(r.query_keys, webRequest().query_keys, "defaults are the shared default values");
  assert.equal(r.flags, 0);
  assert.equal(r.waf, null);
  const explicitUndefined = webRequest("id", undefined);
  assert.equal(explicitUndefined.category, undefined, "a passed undefined stays undefined, as before");
});

test("crc and sha1Hex fast paths = zlib.crc32 and hashlib.sha1", () => {
  const strs = ["", "a", "t:0123456789abcdef", "b:host|/p", "é", "x\u{1F600}y", "\ud800", "z".repeat(5000)];
  for (const s of strs) assert.equal(crc(s), zcrc32(Buffer.from(utf8(s))), JSON.stringify(s.slice(0, 20)));
  for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000, 70000]) {
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) b[i] = (i * 31 + n) & 255;
    assert.equal(sha1Hex(b), createHash("sha1").update(b).digest("hex"), `length ${n}`);
  }
  assert.equal(sha1Hex(new Uint8Array(3)), createHash("sha1").update(Buffer.alloc(3)).digest("hex"), "after a long message");
});

test("linkPass (fused fold) = cpuCandidates + foldLinks on a near-duplicate flood", () => {
  // 600 rows from 12 templates, small perturbations, several entities per template
  const n = 600, dim = 2048, cols = [], vals = [], indptr = [0], ents = [];
  let x = 11;
  const rnd = () => { x = (x * 1103515245 + 12345) >>> 0; return x / 4294967296; };
  for (let i = 0; i < n; i++) {
    const g = i % 12;
    const c = Array.from({ length: 10 }, (_, k) => (g * 97 + k * 13) % dim).sort((a, b) => a - b);
    let v = c.map((_, k) => 1 + ((g + k) % 5) + (i % 3 === 0 ? 0.01 * rnd() : 0));
    const norm = Math.hypot(...v);
    v = v.map((y) => Math.fround(y / norm));
    cols.push(...c); vals.push(...v); indptr.push(cols.length);
    ents.push(`ip:10.0.${g}.${i % 7}`);
  }
  const Q = { indptr: Int32Array.from(indptr), indices: Int32Array.from(cols), data: Float32Array.from(vals) };
  for (const thr of [0.95, 0.999]) {
    const thrF = Math.fround(thr);
    const ix = linkIndex(Q, ents, dim);
    const f = foldLinks(ix);
    f.prejoin(thrF);
    for (let lo = 0; lo < n; lo += 128) f.add(cpuCandidates(ix, Q, thrF, { lo, hi: Math.min(n, lo + 128) }));
    const want = f.result(), got = linkPass(Q, thr, ents, { dim });
    assert.deepEqual(Array.from(got.deg), Array.from(want.deg));
    assert.deepEqual(Array.from(got.best), Array.from(want.best));
    assert.deepEqual(Array.from(got.roots), Array.from(want.roots));
    assert.ok(Array.from(got.deg).some((d) => d > 0), "the flood links");
  }
});
