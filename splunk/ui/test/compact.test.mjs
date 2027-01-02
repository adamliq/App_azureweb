// 0.1.9 stage A (design 3, 16.1; review R11): the compact shuffle (engine/compact.js CShuffle)
// hands JOIN and REDUCE the same tuples in the same order as the plain Shuffle: every take of
// every stage is compared (keys in order, -0, NaN, types) through a tee of both, on the demo,
// the agw demo and a synthetic week from the mock; small chunks, pages and 2 string shards cross
// every chunk boundary; mark and undo in the middle of a slice; the string table's limit; intern
// order never orders anything (R11); the join store and the shuffle are released.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import v8 from "node:v8";
import vm from "node:vm";

import { recordsOf } from "../src/engine/records.js";
import { PlanBuilder, Shuffle, cmpP } from "../src/engine/plan.js";
import { CShuffle, StrTab, ChunkedArray, Col, RecStore } from "../src/engine/compact.js";
import { Config } from "../src/engine/config.js";
import { aggToDict } from "../src/engine/aggregate.js";
import { canonical } from "../src/engine/pyjson.js";
import { webRequest, webValues, WEB_FIELDS } from "../src/engine/parser.js";
import { Week, IR_HEADER } from "./mock/mocksplunk.mjs";
import "../src/engine/extras.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const text = (d, n) => gunzipSync(readFileSync(join(d, n))).toString("utf8");
const cfgOf = (d) => Config.fromDict(JSON.parse(readFileSync(join(d, "config.json"), "utf8")));
const SYNTH_EVENTS = Number(process.env.WP_COMPACT_EVENTS || 200000);

/** a signature that sees key order, -0, NaN, types, Maps and Sets */
function sig(v, out = []) {
  switch (typeof v) {
    case "number": out.push(Object.is(v, -0) ? "n-0" : "n" + String(v)); break;
    case "string": out.push("s" + JSON.stringify(v)); break;
    case "boolean": out.push(v ? "T" : "F"); break;
    case "undefined": out.push("u"); break;
    case "bigint": out.push("b" + v); break;
    default:
      if (v === null) { out.push("N"); break; }
      if (Array.isArray(v)) { out.push("["); for (const x of v) sig(x, out); out.push("]"); break; }
      if (v instanceof Map) { out.push("M{"); for (const [k, x] of v) { sig(k, out); sig(x, out); } out.push("}"); break; }
      if (v instanceof Set) { out.push("S{"); for (const x of v) sig(x, out); out.push("}"); break; }
      out.push(Object.getPrototypeOf(v) === Object.prototype ? "{" : `{${v.constructor?.name}:`);
      for (const k of Object.keys(v)) { out.push(JSON.stringify(k) + ":"); sig(v[k], out); }
      out.push("}");
  }
  return out;
}
const sigStr = (v) => sig(v).join(",");

/** forwards every add to both shuffles; every take is taken from both and compared */
class Tee {
  constructor(a, b) { this.a = a; this.b = b; this.takes = { t: 0, b: 0, p: 0, x: 0 }; this.tuples = 0; this.dest = a.dest; this.diffs = []; }
  add(st, d, rec) { this.a.add(st, d, rec); this.b.add(st, d, rec); }
  take(st, d, cmp) {
    const x = this.a.take(st, d, cmp), y = this.b.take(st, d, cmp);
    const xa = x === null ? null : [...x], ya = y === null ? null : [...y];
    if ((xa === null) !== (ya === null)) this.diffs.push(`${st}/${d}: null`);
    else if (xa !== null) {
      this.takes[st]++;
      this.tuples += xa.length;
      if (xa.length !== ya.length) this.diffs.push(`${st}/${d}: ${xa.length} vs ${ya.length}`);
      else for (let i = 0; i < xa.length; i++) {
        if (sigStr(xa[i]) !== sigStr(ya[i])) { this.diffs.push(`${st}/${d}#${i}`); break; }
      }
    }
    return xa;
  }
  releaseJoin() { this.a.releaseJoin(); return this.b.releaseJoin(); }
  mark() { return [this.a.mark(), this.b.mark()]; }
  undo(m) { this.a.undo(m[0]); this.b.undo(m[1]); }
}

const result = (run) => canonical({ aggs: [...run].map(aggToDict), stats: run.parse_stats, episodes: run.episodes, sessions: run.sessions,
  requests: run.requests, window: run.window, signins: [...run.signins], thin: [...run.thin].map(([k, v]) => [k, v]) });

function teeRun(recs, cfg, purpose, opts = {}) {
  const tee = new Tee(new Shuffle(), new CShuffle({ cmpP: cmpP, ...opts }));
  const pb = new PlanBuilder(cfg, { purpose, shuffle: tee });
  for (const r of recs) pb.add(r);
  const run = pb.finish();
  return { tee, run };
}

function plainRun(recs, cfg, purpose) {
  globalThis.WP_COMPACT = 0;
  try {
    const pb = new PlanBuilder(cfg, { purpose });
    assert.ok(pb.sp instanceof Shuffle);
    for (const r of recs) pb.add(r);
    return pb.finish();
  } finally { delete globalThis.WP_COMPACT; }
}

const SMALL = { pageBits: 4, chunkBits: 4, shards: 2, recPageBits: 8 };

function checkCase(name, recs, cfg, purposes = ["baseline", "detect"]) {
  for (const purpose of purposes) {
    // every take through the tee (small chunks: every boundary crossed)
    const { tee, run } = teeRun(recs, cfg, purpose, SMALL);
    assert.deepEqual(tee.diffs, [], `${name} ${purpose}`);
    assert.ok(tee.takes.p > 0 && tee.tuples > recs.length / 2, `${name}: the takes ran`);
    // the results: plain (WP_COMPACT = 0), the tee, and the default compact PlanBuilder alone
    const want = result(plainRun(recs, cfg, purpose));
    assert.equal(result(run), want, `${name} ${purpose}: tee result`);
    const pb = new PlanBuilder(cfg, { purpose });
    for (const r of recs) pb.add(r);
    assert.equal(result(pb.finish()), want, `${name} ${purpose}: compact result`);
  }
}

test("CShuffle = Shuffle: every take of every stage, the demo baseline and live (with extras)", () => {
  const cfg = cfgOf(DEMO);
  checkCase("demo baseline", recordsOf([text(DEMO, "baseline.wpir.csv.gz"), text(DEMO, "baseline_extras.wpir.csv.gz")]), cfg, ["baseline"]);
  checkCase("demo live", recordsOf([text(DEMO, "live.wpir.csv.gz"), text(DEMO, "live_extras.wpir.csv.gz")]), cfg, ["detect", "baseline"]);
});

test("CShuffle = Shuffle: the agw demo", { skip: !existsSync(join(DEMO, "agw", "baseline.wpir.csv.gz")) }, () => {
  const d = join(DEMO, "agw");
  const cfg = cfgOf(d);
  checkCase("agw baseline", recordsOf([text(d, "baseline.wpir.csv.gz"), ...(existsSync(join(d, "baseline_extras.wpir.csv.gz")) ? [text(d, "baseline_extras.wpir.csv.gz")] : [])]), cfg);
});

test(`CShuffle = Shuffle: a synthetic week of ${SYNTH_EVENTS} events (mock templates, skewed times)`, () => {
  const w = new Week({ events: SYNTH_EVENTS, days: 2, skewMax: 900 });
  const { segs, rows } = w.segments(w.t0, w.t0 + 2 * 86400);
  const lines = [`#wp ${JSON.stringify({ ir: 4, kind: "web", window: [w.t0, w.t0 + 2 * 86400] })}`, IR_HEADER];
  for (const r of w.rows(segs, 0, rows)) lines.push(r.text);
  const recs = recordsOf([lines.join("\n") + "\n"]);
  assert.ok(recs.length > SYNTH_EVENTS * 0.9);
  const cfg = cfgOf(DEMO);
  const { tee, run } = teeRun(recs, cfg, "baseline", { pageBits: 6, chunkBits: 6, shards: 2 });
  assert.deepEqual(tee.diffs, []);
  assert.ok(run.sessions > 0);
});

test("reverse-order interning gives the same takes (intern ids never order anything, R11)", () => {
  const cfg = cfgOf(DEMO);
  const recs = recordsOf([text(DEMO, "live.wpir.csv.gz")]);
  // the strings of a first run, interned in reverse order before the second
  const first = new CShuffle({ cmpP: cmpP });
  const pb1 = new PlanBuilder(cfg, { purpose: "baseline", shuffle: first });
  for (const r of recs) pb1.add(r);
  const strs = [];
  for (let i = 0; i < first.strs.size; i++) strs.push(first.strs.str(i));
  assert.ok(strs.length > 100);
  const rev = new CShuffle({ cmpP: cmpP });
  for (let i = strs.length - 1; i >= 0; i--) rev.strs.id(strs[i]);
  assert.notEqual(rev.strs.id(strs[1]), first.strs.id(strs[1]), "the ids differ");
  const tee = new Tee(new Shuffle(), rev);
  const pb = new PlanBuilder(cfg, { purpose: "baseline", shuffle: tee });
  for (const r of recs) pb.add(r);
  const run = pb.finish();
  assert.deepEqual(tee.diffs, []);
  assert.equal(result(run), result(plainRun(recs, cfg, "baseline")));
});

test("mark and undo in the middle of a slice: the re-fed records give the straight feed's takes and result", () => {
  const cfg = cfgOf(DEMO);
  // the Enricher (threat list) active: its cache is pure, so an undone part changes nothing
  cfg.threat_ips = ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"];
  const recs = recordsOf([text(DEMO, "baseline.wpir.csv.gz"), text(DEMO, "baseline_extras.wpir.csv.gz")]);
  const want = result(plainRun(recs, cfg, "baseline"));
  for (const opts of [SMALL]) {
    const tee = new Tee(new Shuffle(), new CShuffle({ cmpP: cmpP, ...opts }));
    const pb = new PlanBuilder(cfg, { purpose: "baseline", shuffle: tee });
    const a = Math.floor(recs.length * 0.3), b = Math.floor(recs.length * 0.55);
    for (let i = 0; i < a; i++) pb.add(recs[i]);
    const cp = pb.checkpoint();
    const statsAt = JSON.stringify(pb.stats);
    for (let i = a; i < b; i++) pb.add(recs[i]);        // a slice streamed in part, then retried
    assert.equal(pb.records, b);
    pb.restore(cp);
    assert.equal(pb.records, a);
    assert.equal(JSON.stringify(pb.stats), statsAt);
    for (let i = a; i < recs.length; i++) pb.add(recs[i]);
    const run = pb.finish();
    assert.deepEqual(tee.diffs, []);
    assert.equal(result(run), want);
    assert.throws(() => pb.checkpoint(), /after finish/);
  }
  // the compact builder alone (no tee)
  const pb = new PlanBuilder(cfg, { purpose: "baseline" });
  for (let i = 0; i < 500; i++) pb.add(recs[i]);
  const cp = pb.checkpoint();
  for (let i = 500; i < 2000; i++) pb.add(recs[i]);
  pb.restore(cp);
  const cp2 = pb.checkpoint();
  for (let i = 500; i < 900; i++) pb.add(recs[i]);
  pb.restore(cp2);
  for (let i = 500; i < recs.length; i++) pb.add(recs[i]);
  assert.equal(result(pb.finish()), want);
});

test("chunked structures: every boundary of 2^4 chunks, pages and 2 shards", () => {
  const c = new ChunkedArray(4);
  for (let i = 0; i < 100; i++) assert.equal(c.push("v" + i), i);
  assert.equal(c.length, 100);
  for (let i = 0; i < 100; i++) assert.equal(c.get(i), "v" + i);
  c.truncate(33);
  assert.equal(c.length, 33);
  c.push("x");
  assert.equal(c.get(33), "x");
  assert.equal(c.chunks.length, 3);
  const col = new Col("f64", { pageBits: 4, firstBits: 2 });
  for (let i = 0; i < 70; i++) col.push(i === 7 ? -0 : i + 0.5);
  assert.equal(col.n, 70);
  assert.ok(Object.is(col.get(7), -0));
  for (let i = 0; i < 70; i++) if (i !== 7) assert.equal(col.get(i), i + 0.5);
  assert.equal(col.pages.length, 5);
  assert.ok(col.pages.slice(0, 4).every((p) => p.length === 16));
  const st = new StrTab({ shards: 2, chunkBits: 4 });
  const ids = [];
  for (let i = 0; i < 200; i++) ids.push(st.id("s" + (i % 150)));
  assert.equal(st.size, 151);
  for (let i = 0; i < 200; i++) assert.equal(st.str(ids[i]), "s" + (i % 150));
  assert.ok(st.maps.every((m) => m.size > 20), "both shards used");
  // records across small pages: values, key order, defaults, -0, NaN, nested references
  const rs = new RecStore(new StrTab({ shards: 2, chunkBits: 4 }), { pageBits: 8, chunkBits: 4 });
  const qk = ["a", "b"];
  const items = [];
  for (let i = 0; i < 300; i++) {
    const r = webRequest("id" + i, "afd", 1.7e9 + i / 7, "res", "h" + (i % 5), "GET", "/p/" + i, "/p/{n}", i % 3 ? qk : [], [], i % 2 ? 200 : -0);
    r.latency_ms = i === 5 ? NaN : i * 1.25;
    r.marks = i % 4 ? "" : "m" + i;
    items.push(r);
  }
  items.push({ kind: "waf", id: "w1", ts: 5, __proto__x: 1, n: -3, big: 2n ** 70n, f: null, t: true, nested: { a: [1] } });
  items.push(Object.assign(Object.create(null), { kind: "odd" }));
  const hs = items.map((o) => rs.put(o));
  assert.ok(rs.pages.length > 1);
  hs.forEach((h, i) => {
    const got = rs.get(h);
    assert.equal(sigStr(got), sigStr(items[i]), `item ${i}`);
    assert.equal(Object.keys(got).join(), Object.keys(items[i]).join());
    if (i < 300) assert.notEqual(got, items[i], "a fresh object");
  });
  assert.equal(rs.get(hs[1]).query_keys, qk, "nested arrays by reference");
  assert.equal(rs.get(hs.at(-1)), items.at(-1), "an object of another prototype is kept whole");
  // a __proto__ key survives
  const pj = JSON.parse('{"kind":"x","__proto__":5,"a":1}');
  const hp = rs.put(pj);
  assert.equal(sigStr(rs.get(hp)), sigStr(pj));
});

test("webValues reads every WebRequest field in WEB_FIELDS order (the compact codec's named loads)", () => {
  const vals = WEB_FIELDS.map((k, i) => `v${i}:${k}`);
  const r = webRequest(...vals);
  assert.deepEqual(webValues(r), vals);
  assert.deepEqual(Object.keys(r), ["kind", ...WEB_FIELDS]);
});

test("StrTab: over its limit throws compact_limit (a MemoryGuardError), never wraps", () => {
  const st = new StrTab({ shards: 2, limit: 10 });
  for (let i = 1; i < 10; i++) st.id("x" + i);
  assert.equal(st.size, 10);
  assert.equal(st.id("x3"), 3, "a known string is still found");
  assert.throws(() => st.id("y"), (e) => e.name === "MemoryGuardError" && e.code === "compact_limit" && e.detail.code === "compact_limit");
  const sp = new CShuffle({ strLimit: 4 });
  assert.throws(() => { for (let i = 0; i < 10; i++) sp.add("p", 0, ["g" + i, "e", 1, "id", 1, i, [{ kind: "z" }, "ip", "d", "", [], true]]); }, /compact records/);
});

test("the join store is released after JOIN and the shuffle after REDUCE (WeakRef, gc)", async () => {
  v8.setFlagsFromString("--expose-gc");
  const gc = vm.runInNewContext("gc");
  const cfg = cfgOf(DEMO);
  const recs = recordsOf([text(DEMO, "baseline.wpir.csv.gz")]);
  const pb = new PlanBuilder(cfg, { purpose: "baseline" });
  for (const r of recs) pb.add(r);
  assert.ok(pb.sp instanceof CShuffle);
  const [rsj, shuffle, strs] = ((sp) => [new WeakRef(sp.rsj), new WeakRef(sp), new WeakRef(sp.strs)])(pb.sp);
  let joined = false, reduced = false;
  pb.step = (e) => {
    if (e?.stage === "reduce" && e.done === 0 && !joined) { joined = true; }
    if (e === "cross") reduced = true;
  };
  const it = pb._steps();
  // run to the first REDUCE partition: JOIN is done
  let r = it.next();
  while (!r.done && !joined) r = it.next();
  assert.ok(joined);
  gc();
  await new Promise((res) => setImmediate(res));
  gc();
  assert.equal(rsj.deref(), undefined, "the t/b record store is gone after JOIN");
  assert.ok(shuffle.deref() !== undefined, "the shuffle is alive during REDUCE");
  while (!r.done) r = it.next();
  assert.ok(reduced && r.value.sessions > 0);
  assert.equal(pb.sp, null);
  gc();
  await new Promise((res) => setImmediate(res));
  gc();
  assert.equal(shuffle.deref(), undefined, "the shuffle is gone after REDUCE");
  assert.equal(strs.deref(), undefined, "its string table too");
});
