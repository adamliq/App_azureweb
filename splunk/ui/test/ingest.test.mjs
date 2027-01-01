// The ingest layer (splunk/src/ingest/): row splitter, gzip fallback, SPL helpers, the slice and
// block planner, the REST client against a fake splunkd, and the three sources.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import zlib from "node:zlib";

import { RowSplitter, splitRows, hasSentinel } from "../src/ingest/splitter.js";
import { gunzipStream, maybeGunzip, readAll, isJunkError } from "../src/ingest/gunzip.js";
import { SplunkClient, SplunkError, csrfFromCookie, searchText, countRows } from "../src/ingest/rest.js";
import { irSearch, censusSearch, skewSearch, expandMacros, parseCensus, parseSkew, padFromSkew, csvObjects } from "../src/ingest/spl.js";
import { sliceWindows, planBlocks, makePlan, planWindowsArg, fnv1a, rowsPerEvent } from "../src/ingest/plan.js";
import { runSlice, runPlan, splitSlice, bytesStream } from "../src/ingest/source.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { FileSource, classify, memoryFile } from "../src/ingest/files.js";
import { DemoSource } from "../src/ingest/demo.js";
import { IrReader, parseIr, readIr, HEADER, SENTINEL, IR_VERSION } from "../src/engine/ir.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..", "..", "..");
const FIX = join(ROOT, "tests", "fixtures", "ir");
const DEMO = join(ROOT, "docs", "demo", "data");
const oddBytes = new Uint8Array(readFileSync(join(FIX, "odd.wpir.csv")));
const oddText = new TextDecoder().decode(oddBytes);
const enc = new TextEncoder();
const dec = new TextDecoder();

function rowsOf(text) {
  const out = [];
  const r = new IrReader((row) => out.push(row.slice()));
  r.push(text); r.end();
  return { rows: out, meta: r.meta, complete: r.complete };
}

function chunkRows(chunks) {
  const all = [];
  for (const c of chunks) {
    const t = dec.decode(c.bytes);
    assert.ok(t.split("\n").some((l) => l.startsWith("cat,f00")), "each chunk carries the header");
    all.push(...rowsOf(t).rows);
  }
  return all;
}

// deterministic pseudo-random cut points
function cuts(n, seed, max) {
  let s = seed >>> 0;
  const out = [];
  for (let o = 0; o < n;) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const k = 1 + (s % max);
    out.push([o, Math.min(n, o + k)]);
    o += k;
  }
  return out;
}

// --------------------------------------------------------------------------- splitter

test("splitter: chunks of complete rows at any input split equal the whole parse", () => {
  const want = rowsOf(oddText);
  assert.ok(want.rows.length > 10 && want.complete);
  for (const [seed, max, chunkBytes] of [[1, 1, 1024], [2, 7, 1024], [3, 300, 1024], [4, 5000, 4096], [5, 1 << 20, 1 << 22]]) {
    const sp = new RowSplitter({ chunkBytes });
    const chunks = [];
    for (const [a, b] of cuts(oddBytes.length, seed, max)) chunks.push(...sp.push(oddBytes.subarray(a, b)));
    chunks.push(...sp.end());
    assert.deepEqual(chunkRows(chunks), want.rows, `seed ${seed}`);
    assert.equal(sp.rows, want.rows.length);
    assert.equal(sp.complete, true);
    assert.equal(chunks.reduce((a, c) => a + c.rows, 0), want.rows.length);
    assert.equal(chunks.at(-1).final, true);
    if (chunkBytes === 1024) assert.ok(chunks.length > 2, "small chunkBytes gives several chunks");
    // the stream's own meta line is carried into every chunk
    for (const c of chunks) assert.ok(dec.decode(c.bytes).startsWith("#wp "), "meta carried");
  }
});

test("splitter: caller meta replaces the stream's; CRLF; no trailing newline; rows after the sentinel", () => {
  const body = 'cat,f00,f01\r\nafd,"a\r\nb",x\r\nwaf,"q""uote",y\r\n~end,,\r\nafd,late,z';
  const sp = new RowSplitter({ chunkBytes: 1 << 20, meta: { ir: 1, window: [1, 2] } });
  const chunks = [...sp.push(enc.encode(body)), ...sp.end()];
  assert.equal(chunks.length, 1);
  const t = dec.decode(chunks[0].bytes);
  assert.ok(t.startsWith('#wp {"ir":1,"window":[1,2]}\n'));
  const got = rowsOf(t);
  assert.deepEqual(got.meta, { ir: 1, window: [1, 2] });
  assert.deepEqual(got.rows.map((r) => r.slice(0, 3)), [["afd", "a\r\nb", "x"], ["waf", 'q"uote', "y"]]);
  assert.equal(sp.complete, true);
  assert.equal(sp.afterEnd, 1);
  assert.equal(sp.rows, 2);
  // a stream that never sends the sentinel is not complete; its last row without \n is kept
  const sp2 = new RowSplitter();
  const c2 = [...sp2.push(enc.encode("cat,f00\nafd,1\nwaf,2")), ...sp2.end()];
  assert.equal(sp2.complete, false);
  assert.deepEqual(rowsOf(dec.decode(c2[0].bytes)).rows.map((r) => r[1]), ["1", "2"]);
  // a header with cat not first, and a quoted sentinel
  const sp3 = new RowSplitter();
  const c3 = [...sp3.push(enc.encode('f00,cat\n1,afd\n,"~end"\n')), ...sp3.end()];
  assert.equal(sp3.complete, true);
  assert.equal(sp3.rows, 1);
  assert.equal(rowsOf(dec.decode(c3[0].bytes)).rows[0][0], "afd");
  assert.equal(hasSentinel('cat,f00\nafd,1\n"~end",\r\n'), true);
  assert.equal(hasSentinel("cat,f00\nafd,1\n"), false);
});

test("splitRows: async generator, pulls lazily, reports completion", async () => {
  let pulls = 0;
  const src = new ReadableStream({
    pull(c) {
      const i = pulls++;
      if (i * 997 >= oddBytes.length) { c.close(); return; }
      c.enqueue(oddBytes.slice(i * 997, (i + 1) * 997));
    },
  }, { highWaterMark: 0 });
  const it = splitRows(src, { chunkBytes: 1024 });
  const first = await it.next();
  assert.equal(first.done, false);
  assert.ok(pulls < Math.ceil(oddBytes.length / 997), "did not read ahead of the consumer");
  const chunks = [first.value];
  let res;
  for (;;) { const r = await it.next(); if (r.done) { res = r.value; break; } chunks.push(r.value); }
  assert.equal(res.complete, true);
  assert.equal(res.bytes, oddBytes.length);
  assert.deepEqual(chunkRows(chunks), rowsOf(oddText).rows);
  assert.equal(res.endTag, parseIr(oddText).endTag, "the ~end row's f29 (CISA tag) is kept");
});

test("splitter: the ~end f29 tag through any split, a reordered header, IR 2 and runSlice", async () => {
  const tag = parseIr(oddText).endTag;
  assert.match(tag, /^c261455@[0-9a-f]{12}$/);
  for (const step of [1, 13, 4096]) {
    const sp = new RowSplitter({ chunkBytes: 1024 });
    for (let i = 0; i < oddBytes.length; i += step) sp.push(oddBytes.subarray(i, i + step));
    sp.end();
    assert.equal(sp.complete, true);
    assert.equal(sp.endTag, tag, `step ${step}`);
  }
  const order = [...HEADER].reverse();
  const end = order.map((h) => (h === "cat" ? SENTINEL : h === "f29" ? "off" : ""));
  const sp = new RowSplitter();
  sp.push(new TextEncoder().encode(order.join(",") + "\n" + end.join(",") + "\n"));
  sp.end();
  assert.equal(sp.endTag, "off");
  const v2 = new RowSplitter();
  v2.push(new TextEncoder().encode(HEADER.slice(0, -1).join(",") + "\n" + SENTINEL + "\n"));
  v2.end();
  assert.equal(v2.complete, true);
  assert.equal(v2.endTag, "");
  const src = { open: async () => bytesStream(oddBytes, 500) };
  const r = await runSlice(src, { id: "s1", window: [0, 1], earliest: 0, latest: 1, ownMeta: true }, {});
  assert.equal(r.complete, true);
  assert.equal(r.endTag, tag);
});

// ------------------------------------------------------------------------------- gzip

const memberA = zlib.gzipSync(Buffer.from(oddText.slice(0, 1500)));
const memberB = zlib.gzipSync(Buffer.from(oddText.slice(1500)));
const multi = new Uint8Array(Buffer.concat([memberA, memberB]));

// Chromium's behaviour: the first member's bytes, then "Junk found after end of compressed data"
class ChromiumLikeDecompression {
  constructor() {
    let all = [];
    let resolveDone;
    const written = new Promise((r) => { resolveDone = r; });
    this.writable = new WritableStream({ write(c) { all.push(c); }, close() { resolveDone(); } });
    let queue = null;
    this.readable = new ReadableStream({
      async pull(ctl) {
        if (queue === null) {
          await written;
          const out = new Uint8Array(zlib.gunzipSync(memberA));   // only the first member
          queue = [out.subarray(0, 700), out.subarray(700)];
        }
        if (queue.length) ctl.enqueue(queue.shift());
        else ctl.error(new TypeError("Junk found after end of compressed data."));
      },
    }, { highWaterMark: 0 });
  }
}

// fflate's Gunzip interface over node:zlib (handles several members)
class FakeGunzip {
  constructor(ondata) { this.ondata = ondata; this.parts = []; }
  push(chunk, final) {
    this.parts.push(Buffer.from(chunk));
    if (final) {
      const out = new Uint8Array(zlib.gunzipSync(Buffer.concat(this.parts)));
      for (let o = 0; o < out.length; o += 512) this.ondata(out.subarray(o, o + 512), false);
      this.ondata(new Uint8Array(0), true);
    }
  }
}

test("gzip: multi-member fallback restarts with Gunzip and skips what was delivered", async () => {
  const opens = [];
  const open = () => { opens.push(1); return bytesStream(multi, 333); };
  const out = await readAll(gunzipStream(open, { Decompression: ChromiumLikeDecompression, Gunzip: FakeGunzip }));
  assert.equal(dec.decode(out), oddText);
  assert.equal(opens.length, 2, "reopened once for the fallback");
  // without a fallback the platform error surfaces
  await assert.rejects(readAll(gunzipStream(open, { Decompression: ChromiumLikeDecompression })), /Junk found/);
  assert.ok(isJunkError(new Error("Junk found after end of compressed data.")));
  // the platform's own stream (Node reads every member)
  assert.equal(dec.decode(await readAll(gunzipStream(() => bytesStream(multi, 100)))), oddText);
  // maybeGunzip: gzip by magic, plain text passed through, first chunk replayed
  assert.equal(dec.decode(await readAll(await maybeGunzip(() => bytesStream(multi, 64),
    { Decompression: ChromiumLikeDecompression, Gunzip: FakeGunzip }))), oddText);
  assert.equal(dec.decode(await readAll(await maybeGunzip(() => bytesStream(oddBytes, 64)))), oddText);
});

// ------------------------------------------------------------------------------- SPL

function macrosConf() {
  const text = readFileSync(join(ROOT, "splunk", "app", "webprint", "default", "macros.conf"), "utf8");
  const defs = {};
  let name = null;
  for (const line of text.split("\n")) {
    const m = /^\[(.+)\]$/.exec(line);
    if (m) { name = m[1]; continue; }
    if (name && line.startsWith("definition = ")) defs[name] = line.slice(13);
  }
  return defs;
}

test("spl: macro calls, expansion, census and skew parsing, pad", () => {
  assert.equal(irSearch("web"), "`webprint_ir_web`");
  assert.equal(irSearch("extras"), "`webprint_ir_extras`");
  assert.throws(() => irSearch("census"));
  assert.ok(censusSearch().startsWith("| `webprint_census`"));
  assert.equal(searchText(censusSearch()), censusSearch());
  assert.equal(searchText(irSearch("web")), "search `webprint_ir_web`");
  const defs = macrosConf();
  for (const k of ["webprint_ir_web", "webprint_ir_extras", "webprint_census", "webprint_skew", "webprint_records", "webprint_base"]) {
    assert.ok(defs[k], k);
  }
  for (const s of [irSearch("web", defs), irSearch("extras", defs), censusSearch(defs), skewSearch(defs)]) {
    assert.ok(!s.includes("`"), "fully expanded");
  }
  assert.ok(censusSearch(defs).startsWith("| tstats count where "));
  assert.equal(expandMacros("`a` x", { a: "`b`", b: "y" }), "y x");

  const census = parseCensus('t,count\n1765065600,10\n1765062000,5\n"1765065600",2\n1765069200,0\n');
  assert.deepEqual(census, [[1765062000, 5], [1765065600, 12]]);
  assert.deepEqual(parseCensus('"_time",count\n"2026-12-04 00:00:00.000 GMT",238\n"2026-12-04 01:00:00.000+01:00",3\n'),
    [[Date.UTC(2026, 11, 4) / 1000, 241]]);
  const sk = parseSkew("count,p01,p99,max,min\n5000,-1.5,1130.2,3542,-2\n");
  assert.deepEqual(sk, { count: 5000, p01: -1.5, p99: 1130.2, max: 3542, min: -2 });
  assert.equal(padFromSkew(sk), 3600);
  assert.equal(padFromSkew({ count: 10, p01: -2, p99: 20, max: 30, min: -5 }), 300);
  assert.equal(padFromSkew({ count: 10, p01: -2, p99: 400, max: 700.2, min: -5 }), 761);
  assert.equal(padFromSkew({ count: 0 }), 3600);
  assert.deepEqual(csvObjects('a,b\n"x,1","y""z"\n'), [{ a: "x,1", b: 'y"z' }]);
});

// ------------------------------------------------------------------------------- plan

const T0 = Date.UTC(2026, 10, 1) / 1000;          // a Sunday, 00:00 UTC
function flatCensus(days, perHour, t0 = T0) {
  return Array.from({ length: days * 24 }, (_, h) => [t0 + h * 3600, perHour + (h % 7)]);
}

test("plan: slices on hour boundaries, budgeted rows, big hours split, never over 24 h", () => {
  const census = flatCensus(3, 100);
  const w = sliceWindows(census, T0 + 1800, T0 + 3 * 86400, { sliceRows: 1000 });
  assert.equal(w[0].window[0], T0 + 1800);
  assert.equal(w.at(-1).window[1], T0 + 3 * 86400);
  for (let i = 1; i < w.length; i++) {
    assert.equal(w[i].window[0], w[i - 1].window[1], "contiguous");
    assert.equal(w[i].window[0] % 3600, 0, "hour aligned");
  }
  for (const s of w) assert.ok(s.estRows <= 1000);
  const total = census.reduce((a, [, c]) => a + c, 0) - census[0][1] / 2;
  assert.ok(Math.abs(w.reduce((a, s) => a + s.estRows, 0) - total) <= w.length);
  const quiet = sliceWindows(census, T0, T0 + 3 * 86400, { sliceRows: 1e12 });
  assert.ok(quiet.every((s) => s.window[1] - s.window[0] <= 86400));
  assert.equal(quiet.length, 3);
  const hot = sliceWindows([[T0, 50_000]], T0, T0 + 3600, { sliceRows: 1000 });
  assert.equal(hot.length, 12, "at most 3600/300 parts");
  assert.ok(hot.every((s) => s.window[1] - s.window[0] >= 300));
});

test("plan: blocks are deterministic, within budget, stratified, separated by >= idle_gap", () => {
  const census = flatCensus(28, 1000);
  const total = census.reduce((a, [, c]) => a + c, 0);
  const opts = { budgetRows: Math.floor(total / 4), blockHours: 12, idleGap: 1800, seed: 7 };
  const a = planBlocks(census, T0, T0 + 28 * 86400, opts);
  const b = planBlocks(census, T0, T0 + 28 * 86400, opts);
  assert.deepEqual(a, b);
  assert.equal(a.sampled, true);
  assert.ok(a.estRows <= opts.budgetRows);
  assert.ok(a.estRows >= opts.budgetRows * 0.9, "fills the budget");
  for (let i = 1; i < a.blocks.length; i++) assert.ok(a.blocks[i][0] - a.blocks[i - 1][1] >= 1800);
  const strata = new Set();
  for (const [x, y] of a.blocks) {
    for (let t = x; t < y; t += 43200) { const d = new Date(t * 1000); strata.add(d.getUTCDay() * 2 + (d.getUTCHours() >= 12)); }
  }
  assert.equal(strata.size, 14, "every weekday and both halves of the day");
  // newest first: the newest tile is in
  assert.equal(a.blocks.at(-1)[1], T0 + 28 * 86400);
  // a small block length with a long idle gap: chosen blocks still keep their distance
  const c = planBlocks(census, T0, T0 + 28 * 86400, { ...opts, blockHours: 1, idleGap: 5400 });
  for (let i = 1; i < c.blocks.length; i++) assert.ok(c.blocks[i][0] - c.blocks[i - 1][1] >= 5400);
  // under budget: the whole window, not sampled
  assert.deepEqual(planBlocks(census, T0, T0 + 86400, { budgetRows: 1e9 }).blocks, [[T0, T0 + 86400]]);
});

test("plan: makePlan ids, pads, extras slices, windows for the Python side", () => {
  const census = flatCensus(10, 1000);
  const req = { purpose: "baseline", earliest: T0, latest: T0 + 10 * 86400, budgetRows: 60_000, extras: true };
  const p = makePlan(req, { census, pad: 900, sliceRows: 20_000, seed: 1 });
  assert.deepEqual(makePlan(req, { census, pad: 900, sliceRows: 20_000, seed: 1 }), p);
  assert.notEqual(makePlan(req, { census, pad: 600, sliceRows: 20_000, seed: 1 }).id, p.id);
  assert.match(p.id, /^baseline-[0-9a-f]{8}$/);
  assert.equal(p.sampled, true);
  const web = p.slices.filter((s) => s.kind === "web"), ex = p.slices.filter((s) => s.kind === "extras");
  assert.ok(web.length && ex.length);
  for (const s of p.slices) {
    assert.equal(s.earliest, s.window[0] - 900);
    assert.equal(s.latest, s.window[1] + 900);
    assert.ok(p.blocks.some(([a, b]) => s.window[0] >= a && s.window[1] <= b));
  }
  assert.equal(planWindowsArg(p), p.blocks.map(([a, b]) => `${a},${b}`).join(";"));
  const live = makePlan({ purpose: "live", earliest: T0, latest: T0 + 86400 }, { census, pad: 300 });
  assert.equal(live.sampled, false);
  assert.equal(planWindowsArg(live), `${T0},${T0 + 86400}`);
  assert.equal(fnv1a("abc"), "1a47e90b");
  assert.equal(rowsPerEvent(300, 100), 3);
  assert.deepEqual(splitSlice({ id: "w", window: [0, 3600], earliest: -60, latest: 3660 }).map((s) => [s.id, s.window, s.earliest, s.latest]),
    [["wa", [0, 1800], -60, 1860], ["wb", [1800, 3600], 1740, 3660]]);
  assert.equal(splitSlice({ id: "w", window: [0, 500], earliest: 0, latest: 500 }), null);
});

// ------------------------------------------------------------------------- fake splunkd

const CSRF = "tok-123";
const IR_BODY = (n, label = "afd", sentinel = true) => {
  let t = HEADER.join(",") + "\n";
  for (let i = 0; i < n; i++) t += `${label},2026-12-15T10:00:${String(i % 60).padStart(2, "0")}Z,r${i}` + ",".repeat(HEADER.length - 3) + "\n";
  if (sentinel) t += SENTINEL + ",".repeat(HEADER.length - 1) + "\n";
  return t;
};

class FakeSplunk {
  constructor(o = {}) {
    this.o = { exportStatus: 200, exportCut: 0, jobFinalize: 0, fail5xx: 0, results: 120_000, jobFail: false, ...o };
    this.calls = [];
    this.jobs = new Map();
    this.n = 0;
  }
  fetch = async (url, init = {}) => {
    const method = init.method || "GET";
    const [path, qs] = url.split("?");
    const form = init.body ? Object.fromEntries(new URLSearchParams(init.body)) : {};
    const params = Object.fromEntries(new URLSearchParams(qs || ""));
    this.calls.push({ method, path, form, params, headers: init.headers || {} });
    assert.ok(path.startsWith("/en-US/splunkd/__raw/servicesNS/-/webprint/"), path);
    if (method !== "GET") assert.equal(init.headers["X-Splunk-Form-Key"], CSRF);
    assert.equal(init.credentials, "same-origin");
    if (this.o.fail5xx > 0) { this.o.fail5xx--; return new Response("busy", { status: 503 }); }
    const rel = path.slice("/en-US/splunkd/__raw/servicesNS/-/webprint/".length);
    if (rel === "search/v2/jobs/export") {
      if (this.o.exportStatus !== 200) return new Response('{"messages":[{"type":"ERROR","text":"blocked"}]}', { status: this.o.exportStatus });
      return new Response(this.body(form.search, this.o.exportCut > 0 ? (this.o.exportCut--, false) : true));
    }
    if (rel === "search/jobs" && method === "POST") {
      const sid = `sid${++this.n}`;
      const fin = this.o.jobFinalize > 0 && (this.o.jobFinalize--, true);
      this.jobs.set(sid, { search: form.search, polls: 0, fin, earliest: Number(form.earliest_time), latest: Number(form.latest_time) });
      return Response.json({ sid });
    }
    let m = /^search\/jobs\/(sid\d+)$/.exec(rel);
    if (m && method === "GET") {
      const j = this.jobs.get(m[1]);
      j.polls++;
      const done = j.polls >= 2;
      const c = { dispatchState: done ? "DONE" : "RUNNING", isDone: done, resultCount: this.count(j.search),
                  isFinalized: j.fin && done, isFailed: this.o.jobFail && done, messages: this.o.jobFail ? [{ type: "FATAL", text: "boom" }] : [] };
      return Response.json({ entry: [{ content: c }] });
    }
    if (m && method === "DELETE") { this.jobs.get(m[1]).deleted = true; return Response.json({}); }
    m = /^search\/v2\/jobs\/(sid\d+)\/results$/.exec(rel);
    if (m) {
      const j = this.jobs.get(m[1]);
      const lines = this.body(j.search, true).split("\n").filter(Boolean);
      const head = lines[0], rows = lines.slice(1);
      const o = Number(params.offset), n = Number(params.count);
      assert.equal(params.output_mode, "csv");
      return new Response([head, ...rows.slice(o, o + n)].join("\n") + "\n");
    }
    return new Response("not found", { status: 404 });
  };
  count(search) { return this.body(search, true).split("\n").filter(Boolean).length - 1; }
  body(search, sentinel) {
    if (/tstats/.test(search) || /webprint_census/.test(search)) return `t,count\n${T0},100\n${T0 + 3600},50\n`;
    if (/webprint_skew|stats count p1/.test(search)) return "count,p01,p99,max,min\n100,-3,200,400,-5\n";
    return IR_BODY(this.o.results, /extras/.test(search) ? "kv" : "afd", sentinel);
  }
}

function client(fake, o = {}) {
  return new SplunkClient({ csrf: CSRF, fetchImpl: fake.fetch, backoffMs: 1, pollMs: 1, ...o });
}

test("rest: CSRF and same-origin, retries on 5xx only, export form, csrf cookie", async () => {
  assert.equal(csrfFromCookie("a=1; splunkweb_csrf_token_8000=abc%3D; b=2", 8000), "abc=");
  assert.equal(csrfFromCookie("splunkweb_csrf_token_8443=x"), "x");
  assert.throws(() => new SplunkClient({ splunkdPath: "https://evil.example/splunkd" }));
  const fake = new FakeSplunk({ fail5xx: 2, results: 10 });
  const c = client(fake);
  const body = dec.decode(await readAll(await c.exportCsv(irSearch("web"), { earliest: 1, latest: 2 })));
  assert.equal(rowsOf(body).rows.length, 10);
  assert.equal(fake.calls.length, 3, "two 503s retried");
  const ex = fake.calls.at(-1);
  assert.deepEqual(ex.form, { search: "search `webprint_ir_web`", output_mode: "csv", count: "0", auto_cancel: "60", earliest_time: "1", latest_time: "2" });
  assert.equal(ex.headers["X-Requested-With"], "XMLHttpRequest");
  const f2 = new FakeSplunk({ exportStatus: 400 });
  await assert.rejects(client(f2).exportCsv("x"), (e) => e instanceof SplunkError && e.status === 400 && /blocked/.test(e.message));
  assert.equal(f2.calls.length, 1, "4xx is not retried");
  const f3 = new FakeSplunk({ fail5xx: 9 });
  await assert.rejects(client(f3, { retries: 2 }).exportCsv("x"), (e) => e.status === 503);
  assert.equal(f3.calls.length, 3);
});

test("rest: job fallback pages CSV in order with one header and deletes the job", async () => {
  const fake = new FakeSplunk({ results: 120_005 });
  const pages = [];
  const c = client(fake, { irPageSize: 50_000 });
  const text = dec.decode(await readAll(c.jobCsv(irSearch("web"), { earliest: 1, latest: 2, onPage: (p) => pages.push(p) })));
  // O10: by default the IR job fallback pages 20 000 rows, two pages in flight
  const d = client(new FakeSplunk({ results: 10 }));
  assert.deepEqual([d.irPageSize, d.pagesInFlight, d.pageSize], [20_000, 2, 50_000]);
  const got = rowsOf(text);
  assert.equal(got.rows.length, 120_005);
  assert.equal(got.complete, true);
  assert.equal(got.rows[50_000][2], "r50000");
  assert.equal(text.split("\n").filter((l) => l.startsWith("cat,")).length, 1);
  assert.deepEqual(pages.map((p) => p.offset), [0, 50_000, 100_000]);
  assert.equal(pages.reduce((a, p) => a + p.rows, 0), 120_006, "rows incl. the sentinel");
  assert.equal(countRows('a,"x\ny"\nb,c'), 2);
  assert.ok([...fake.jobs.values()].every((j) => j.deleted));
  const f2 = new FakeSplunk({ jobFinalize: 1 });
  await assert.rejects(readAll(client(f2).jobCsv("x")), (e) => e.finalized === true);
  assert.ok([...f2.jobs.values()].every((j) => j.deleted));
  const f3 = new FakeSplunk({ jobFail: true });
  await assert.rejects(readAll(client(f3).jobCsv("x")), /search failed: FATAL: boom/);
});

test("SplunkSource: plan from census and skew; export → job fallback; finalized slices split", async () => {
  // plan
  const fake = new FakeSplunk({ results: 50 });
  const src = new SplunkSource({ irJobs: false, edgePad: false, client: client(fake) });
  const plan = await src.plan({ purpose: "live", earliest: T0, latest: T0 + 7200, extras: true });
  assert.deepEqual(plan.census, [[T0, 100], [T0 + 3600, 50]]);
  assert.equal(plan.pad, 3600);
  assert.equal(plan.suggestedPad, 460);
  assert.equal(plan.padWarning, undefined);
  const s1 = new SplunkSource({ irJobs: false, edgePad: false, client: client(new FakeSplunk()), padOverride: 300 });
  const p1 = await s1.plan({ purpose: "live", earliest: T0, latest: T0 + 7200 });
  assert.equal(p1.pad, 300);
  assert.match(p1.padWarning, /up to 400 s/);
  assert.equal(plan.slices.length, 2);
  assert.equal(plan.estRows, 150);
  const censusCall = fake.calls.find((x) => /tstats|webprint_census/.test(x.form.search || ""));
  assert.ok(censusCall.form.search.startsWith("| `webprint_census`"));

  // a slice whose export loses its sentinel twice: retried, then jobs; partial output discarded
  const f2 = new FakeSplunk({ results: 40, exportCut: 5 });
  const s2 = new SplunkSource({ irJobs: false, edgePad: false, client: client(f2) });
  const discarded = [];
  const chunks = [];
  const slice = { id: "web-00000", kind: "web", earliest: 0, latest: 4000, window: [100, 3900], estRows: 40 };
  const r = await runSlice(s2, slice, { onChunk: (c) => chunks.push(c), onDiscard: (s, a) => discarded.push(a), backoffMs: 1 });
  assert.equal(r.rows, 40);
  assert.equal(r.attempts, 3);
  assert.equal(s2.mode, "job");
  assert.deepEqual(discarded, [0, 1]);
  const last = chunks.filter((c) => c.tag === "web-00000").at(-1);
  const t = dec.decode(last.bytes);
  assert.ok(t.startsWith(`#wp {"ir":${IR_VERSION},"kind":"web","slice":"web-00000","window":[100,3900]}`));

  // export blocked (405): jobs from the first attempt
  const f3 = new FakeSplunk({ results: 5, exportStatus: 405 });
  const s3 = new SplunkSource({ irJobs: false, edgePad: false, client: client(f3) });
  const r3 = await runSlice(s3, slice, { backoffMs: 1 });
  assert.equal(r3.rows, 5);
  assert.equal(r3.attempts, 1);
  assert.equal(s3.mode, "job");

  // finalized job: the slice is halved, both halves run, results in plan order
  const f4 = new FakeSplunk({ results: 7, jobFinalize: 1 });
  const s4 = new SplunkSource({ irJobs: false, edgePad: false, client: client(f4), mode: "job" });
  const p4 = { slices: [{ ...slice, window: [0, 3600], earliest: -300, latest: 3900 },
                        { ...slice, id: "web-00001", window: [3600, 7200], earliest: 3300, latest: 7500 }] };
  const res = await runPlan(s4, p4, { concurrency: 1, backoffMs: 1 });
  assert.deepEqual(res.map((x) => x.slice.id), ["web-00000a", "web-00000b", "web-00001"]);
  const halves = res.filter((x) => /[ab]$/.test(x.slice.id));
  assert.equal(halves.length, 2);
  assert.equal(halves[0].slice.earliest, halves[0].slice.window[0] - 300);
  assert.equal(halves[1].slice.latest, halves[1].slice.window[1] + 300);
  assert.ok(res.every((x) => x.rows === 7));
  const searches = [...f4.jobs.values()].map((j) => [j.earliest, j.latest]);
  assert.equal(searches.length, 4);
});

// ------------------------------------------------------------------------------ sources

test("FileSource: classify; IR files (plain, multi-member gzip) stream to the same records", async () => {
  assert.equal(classify("x.wpir.csv", ""), "ir");
  assert.equal(classify("dump.csv", "cat,f00,f01\nafd,1"), "ir");
  assert.equal(classify("dump.csv", "#wp {}\n"), "ir");
  assert.equal(classify("r.json", '{"sessions": 3, "anomalies": []}'), "report");
  assert.equal(classify("b.json", '{"records": [{"category": "x"}]}'), "raw");
  assert.equal(classify("b.jsonl", '{"time": 1}\n{"time": 2}'), "raw");
  assert.equal(classify("state.tar.gz", ""), "state");
  assert.equal(classify("notes.txt", "hello"), "unknown");
  const files = [memoryFile("odd.wpir.csv", oddBytes, 101), memoryFile("odd2.wpir.csv.gz", multi, 77),
                 memoryFile("report.json", enc.encode('{"anomalies":[],"sessions":0}'))];
  const fs = new FileSource({ files });
  const plan = await fs.plan({ purpose: "baseline", earliest: 0, latest: 2e9 });
  assert.equal(plan.slices.length, 2);
  assert.deepEqual(plan.other, [{ name: "report.json", kind: "report", size: 29 }]);
  const want = readIr(oddText);
  for (const s of plan.slices) {
    const chunks = [];
    const r = await runSlice(fs, s, { onChunk: (c) => chunks.push(c), chunkBytes: 2048 });
    assert.equal(r.complete, true);
    const recs = readIr(chunks.map((c) => dec.decode(c.bytes)));
    assert.deepEqual(recs, want, s.name);
  }
});

test("DemoSource: manifest, plan, streamed IR equals the files' row counts, report digest", async () => {
  const names = new Set(readdirSync(DEMO));
  const fetchImpl = async (url) => {
    assert.ok(url.startsWith("demo/data/"), url);
    const name = url.slice("demo/data/".length);
    if (!names.has(name)) return new Response("nope", { status: 404 });
    const body = new Uint8Array(readFileSync(join(DEMO, name)));
    return new Response(body, { headers: { "content-type": name.endsWith(".json") ? "application/json" : "application/gzip" } });
  };
  assert.throws(() => new DemoSource({ base: "https://cdn.example/" }));
  const demo = new DemoSource({ fetchImpl, verify: true });
  const m = await demo.load();
  const cfg = await demo.config();
  assert.ok(cfg && typeof cfg === "object");
  const plan = await demo.plan({ purpose: "live", extras: true });
  assert.deepEqual(plan.slices.map((s) => s.name), m.live);
  for (const s of plan.slices.filter((x) => x.kind === "extras")) {
    let n = 0;
    const counts = {};
    await runSlice(demo, s, { onChunk: (c) => {
      for (const row of rowsOf(dec.decode(c.bytes)).rows) { counts[row[0]] = (counts[row[0]] || 0) + 1; n++; }
    } });
    assert.deepEqual(counts, m.files[s.name].rows);
    assert.equal(n, s.estRows);
  }
  const rep = await demo.pythonReport();
  assert.equal(createHash("sha256").update(rep, "utf8").digest("hex"), m.report.canonical_sha256);
});
