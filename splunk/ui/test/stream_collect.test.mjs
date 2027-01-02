// O4 (splunk/PERFORMANCE.md "Memory guard"): streaming collect. Slices that finish out of order
// (concurrency 2), a retried slice (its first chunks discarded) and a slice Splunk finalized
// (split in two) hand their chunks on in plan order: the records equal those of the buffered
// path, and finished slices waiting for an earlier one stay under the hold limit.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { collect } from "../src/ingest/collect.js";
import { runPlan, bytesStream } from "../src/ingest/source.js";
import { RecordReader } from "../src/engine/records.js";
import { SENTINEL, HEADER } from "../src/engine/ir.js";
import { canonical } from "../src/engine/pyjson.js";
import { makePlan } from "../src/ingest/plan.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const enc = new TextEncoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// the demo live IR's rows, dealt to K slices; every slice's window is the whole day, so the
// reader keeps every row and the records are the slices' rows in plan order
function fixture(K = 5) {
  const text = gunzipSync(readFileSync(join(DEMO, "live.wpir.csv.gz"))).toString("utf8");
  const lines = text.split("\n").filter((l) => l && !l.startsWith("#") && !l.startsWith(SENTINEL));
  const head = lines[0].startsWith("cat,") ? lines.shift() : HEADER.join(",");
  const per = Math.ceil(lines.length / K);
  const parts = Array.from({ length: K }, (_, i) => lines.slice(i * per, (i + 1) * per));
  const W = [0, 4102444800];
  const slices = parts.map((_, i) => ({ id: `web-${String(i).padStart(5, "0")}`, kind: "web", earliest: W[0], latest: W[1], window: W, estRows: parts[i].length }));
  return { head, parts, slices, plan: { id: "live-test", purpose: "live", window: W, pad: 0, slices, estRows: lines.length } };
}

class FakeSource {
  constructor(fx, { delays = [], retry = new Set(), finalize = new Set() } = {}) {
    Object.assign(this, { fx, delays, retry, finalize, kind: "fake", opened: [] });
  }
  async open(slice, signal, { attempt }) {
    this.opened.push(`${slice.id}#${attempt}`);
    const base = slice.id.slice(0, 9), i = Number(base.slice(4));
    let rows = this.fx.parts[i];
    // the halves of a split slice: every row lies in the first half's window (the day is early in [0, 2100))
    if (slice.id.length > 9) rows = slice.id.endsWith("a") ? rows : [];
    await sleep(this.delays[i] || 0);
    const cut = attempt === 0 && this.retry.has(base);           // ends without the sentinel
    const fin = attempt === 0 && this.finalize.has(base) && slice.id.length === 9;
    const body = this.fx.head + "\n" + (cut || fin ? rows.slice(0, rows.length >> 1) : rows).join("\n") + "\n" + (cut || fin ? "" : SENTINEL + ",".repeat(HEADER.length - 1) + "\n");
    if (!fin) return bytesStream(enc.encode(body), 997);
    const bytes = enc.encode(body);
    let o = 0;
    return new ReadableStream({ pull(c) { if (o >= bytes.length) { const e = new Error("finalized"); e.finalized = true; c.error(e); return; } c.enqueue(bytes.slice(o, o + 997)); o += 997; } });
  }
}

const recordsOf = (texts) => { const out = []; for (const t of texts) { const rr = new RecordReader((r) => out.push(r)); rr.push(t); rr.end(); } return out; };

test("streaming collect: out of order, retried and split slices give the buffered path's records, in plan order", { skip: !existsSync(join(DEMO, "live.wpir.csv.gz")) }, async () => {
  const fx = fixture(5);
  const opts = { delays: [60, 5, 30, 1, 10], retry: new Set(["web-00001"]), finalize: new Set(["web-00003"]) };
  const ref = await collect(new FakeSource(fx), fx.plan, { purpose: "live", concurrency: 1, chunkBytes: 4096, backoffMs: 1 });
  const want = recordsOf(ref.texts);
  const texts = [], order = [];
  const src = new FakeSource(fx, opts);
  const got = await collect(src, fx.plan, { purpose: "live", concurrency: 2, chunkBytes: 4096, backoffMs: 1,
    onText: async (t, slice) => { texts.push(t); if (order.at(-1) !== slice.id) order.push(slice.id); await sleep(1); } });
  assert.equal(got.texts, null);
  assert.deepEqual(order, ["web-00000", "web-00001", "web-00002", "web-00003a", "web-00004"]);   // 00003b holds no rows
  assert.ok(src.opened.includes("web-00001#1") && src.opened.includes("web-00003#0"), src.opened.join(" "));
  assert.equal(canonical(recordsOf(texts)), canonical(want));
  assert.equal(got.rows, ref.rows);
  // the buffered path with the same faults is the same as well
  const buf = await collect(new FakeSource(fx, opts), fx.plan, { purpose: "live", concurrency: 2, chunkBytes: 4096, backoffMs: 1 });
  assert.equal(canonical(recordsOf(buf.texts)), canonical(want));
});

test("streaming collect: a full hold buffer makes a finished worker wait for the earlier slice", { skip: !existsSync(join(DEMO, "live.wpir.csv.gz")) }, async () => {
  const fx = fixture(6);
  // slice 0 is slow: the other worker finishes slice 1; with the buffer full it waits for slice 0
  // to be handed on before it opens slice 2, without a limit it goes on
  const run = async (holdBytes) => {
    const ev = [];
    const src = new FakeSource(fx, { delays: [80, 0, 0, 0, 0, 0] });
    const open = src.open.bind(src);
    src.open = (slice, ...r) => { ev.push(`open:${slice.id}`); return open(slice, ...r); };
    const handed = new Set();
    await collect(src, fx.plan, { purpose: "live", concurrency: 2, chunkBytes: 4096, holdBytes,
      onText: async (t, slice) => { if (!handed.has(slice.id)) { handed.add(slice.id); ev.push(`hand:${slice.id}`); } } });
    assert.equal(handed.size, 6);
    return ev;
  };
  const held = await run(1);
  assert.ok(held.indexOf("open:web-00002") > held.indexOf("hand:web-00000"), held.join(" "));
  const free = await run(2 ** 40);
  assert.ok(free.indexOf("open:web-00002") < free.indexOf("hand:web-00000"), free.join(" "));
});

test("runPlan onOrdered: results in key order, a failure wakes every waiting worker", async () => {
  const slices = Array.from({ length: 5 }, (_, i) => ({ id: `s${i}` }));
  const delay = [40, 1, 20, 1, 1];
  const source = { open: async () => { throw new Error("unused"); } };
  // runSlice is the real one: give it a source whose stream is an IR of no rows
  const empty = enc.encode(`${HEADER.join(",")}\n${SENTINEL}${",".repeat(HEADER.length - 1)}\n`);
  let n = 0;
  source.open = async (s) => { await sleep(delay[Number(s.id.slice(1))]); return bytesStream(empty); };
  const seen = [];
  const res = await runPlan(source, { slices: slices.map((s) => ({ ...s, kind: "web", window: [0, 1], earliest: 0, latest: 1 })) },
    { concurrency: 2, onOrdered: async (r) => { seen.push(r.slice.id); n++; }, wait: () => true });
  assert.deepEqual(seen, ["s0", "s1", "s2", "s3", "s4"]);
  assert.deepEqual(res.map((r) => r.slice.id), seen);
  assert.equal(n, 5);
  const bad = { open: async (s) => { await sleep(s.id === "s0" ? 30 : 1); if (s.id === "s0") throw new TypeError("boom"); return bytesStream(empty); } };
  await assert.rejects(runPlan(bad, { slices: slices.map((s) => ({ ...s, kind: "web", window: [0, 1], earliest: 0, latest: 1 })) },
    { concurrency: 2, tries: 1, sliceRetries: 0, onOrdered: async () => {}, wait: () => true }), /boom/);
});

test("live plans slice by liveSliceRows (100 000 rows); a baseline keeps sliceRows", () => {
  const census = Array.from({ length: 48 }, (_, h) => [1_700_000_000 - (1_700_000_000 % 3600) + h * 3600, 20_000]);
  const t0 = census[0][0], t1 = t0 + 48 * 3600;
  const live = makePlan({ purpose: "live", earliest: t0, latest: t1 }, { census, pad: 0 });
  const base = makePlan({ purpose: "baseline", earliest: t0, latest: t1, budgetRows: 1e9 }, { census, pad: 0 });
  assert.equal(live.slices.length, 10);
  assert.ok(live.slices.every((s) => s.estRows <= 100_000));
  assert.equal(base.slices.length, 2);                                // 24 h at most
  assert.equal(makePlan({ purpose: "live", earliest: t0, latest: t1 }, { census, pad: 0, sliceRows: 1e6 }).slices.length, 2);
});

// 0.1.9 stage A (design 4): the head-of-line slice streams to a consumer that can roll back; a
// retried or split slice is undone to its mark first, so the records are the buffered path's
function rollbackSink() {
  const texts = [], order = [];
  let marks = 0, undos = 0;
  return {
    texts, order, get marks() { return marks; }, get undos() { return undos; },
    onText: async (t, slice) => { texts.push(t); if (order.at(-1) !== slice.id) order.push(slice.id); await sleep(0); },
    rollback: {
      mark: async () => { marks++; return { n: texts.length, o: order.length }; },
      undo: async (m) => { undos++; texts.length = m.n; order.length = m.o; },
    },
  };
}

test("head slice streaming: retried and split head slices are undone, the records equal the buffered path's", { skip: !existsSync(join(DEMO, "live.wpir.csv.gz")) }, async () => {
  const fx = fixture(5);
  const ref = await collect(new FakeSource(fx), fx.plan, { purpose: "live", concurrency: 1, chunkBytes: 4096, backoffMs: 1 });
  const want = canonical(recordsOf(ref.texts));
  for (const [faults, conc] of [[{ retry: new Set(["web-00000"]), finalize: new Set(["web-00002"]) }, 2],
    [{ retry: new Set(["web-00000", "web-00003"]), finalize: new Set(["web-00000"]), delays: [5, 40, 0, 20, 1] }, 2],
    [{ retry: new Set(["web-00001"]) }, 1], [{ delays: [60, 5, 30, 1, 10] }, 3]]) {
    const k = rollbackSink();
    const got = await collect(new FakeSource(fx, faults), fx.plan, { purpose: "live", concurrency: conc, chunkBytes: 4096, backoffMs: 1,
      onText: k.onText, rollback: k.rollback });
    assert.equal(canonical(recordsOf(k.texts)), want, JSON.stringify([...(faults.retry || [])]));
    assert.ok(got.stream.streamedChunks > 0, "the head slice streamed");
    assert.equal(k.undos, got.stream.undone);
    if (faults.retry?.has("web-00000")) assert.ok(got.stream.undone >= 1, "the streamed head slice was undone");
    // plan order, each slice once
    assert.deepEqual(k.order.filter((x, i, a) => a.indexOf(x) === i), k.order);
  }
});

test("head slice streaming holds fewer bytes than the buffered path (slow head, fast others)", { skip: !existsSync(join(DEMO, "live.wpir.csv.gz")) }, async () => {
  const fx = fixture(6);
  const k = rollbackSink();
  const got = await collect(new FakeSource(fx, { delays: [0, 30, 30, 30, 30, 30] }), fx.plan, { purpose: "live", concurrency: 2, chunkBytes: 4096,
    onText: k.onText, rollback: k.rollback });
  const plain = await collect(new FakeSource(fx, { delays: [0, 30, 30, 30, 30, 30] }), fx.plan, { purpose: "live", concurrency: 2, chunkBytes: 4096,
    onText: async () => {} });
  assert.ok(got.stream.streamedChunks > plain.stream.streamedChunks);
  assert.equal(plain.stream.streamedChunks, 0, "without rollback nothing streams");
  assert.ok(got.stream.heldChunks < plain.stream.heldChunks);
});
