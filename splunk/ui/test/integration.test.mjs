// The integration seams added for the Splunk end-to-end path (splunk/README.md): the engine
// pulling a Splunk plan through the ingest layer (src/ingest/collect.js), retries that never
// count a chunk twice, the IR diagnostics, the engine scoring through the compute ladder
// (pipeline -> Runtime.searchMany / loo / links) with the same report as in-process, and the
// "Copy LLM prompt" text. The live Splunk run is splunk/docker/page_e2e.cjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { proxyPath, collect, splunkSource, isPlanned } from "../src/ingest/collect.js";
import { bytesStream } from "../src/ingest/source.js";
import { SENTINEL } from "../src/engine/ir.js";
import { EngineSession, irDiagnostics, recordsOf } from "../src/engine/index.js";
import { Runtime } from "../src/compute/ladder.js";
import { buildPrompt, primaryType, dumpsIndent, scrub } from "../src/engine/prompt.js";

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, "..", "..", "..", "docs", "demo", "data");
const text = (n) => gunzipSync(readFileSync(join(DEMO, n))).toString("utf8");
const body = (t) => t.split("\n").filter((l) => !l.startsWith("#wp")).join("\n");
const enc = new TextEncoder();
const BIG = [0, 4e9];

/** A stand-in for SplunkSource: every slice streams a demo IR file; `fail` breaks attempts. */
class FakeSource {
  constructor(files, { fail = {} } = {}) { this.kind = "splunk"; this.files = files; this.fail = fail; this.opened = []; this.planned = 0; }
  async plan(req) {
    this.planned++;
    return { id: "p", purpose: req.purpose, window: [req.earliest, req.latest], pad: 0, estRows: 0, sampled: false,
      slices: Object.keys(this.files).map((id) => ({ id, kind: id.split("-")[0], earliest: req.earliest, latest: req.latest, window: [req.earliest, req.latest], estRows: 0 })) };
  }
  async open(slice, signal, { attempt }) {
    this.opened.push(`${slice.id}#${attempt}`);
    const bytes = enc.encode(body(this.files[slice.id]));
    if ((this.fail[slice.id] || 0) > attempt) {
      // half the bytes, then the connection drops
      const half = bytes.slice(0, Math.floor(bytes.length / 2));
      let sent = false;
      return new ReadableStream({ pull(c) { if (!sent) { sent = true; c.enqueue(half); } else c.error(Object.assign(new TypeError("network reset"), { transient: true })); } });
    }
    return bytesStream(bytes, 1 << 16);
  }
  onError() { return true; }
}

test("proxyPath keeps the splunkd proxy same-origin", () => {
  assert.equal(proxyPath("https://splunk.example:8000/en-US/splunkd/__raw"), "/en-US/splunkd/__raw");
  assert.equal(proxyPath("/root/de-DE/splunkd/__raw/"), "/root/de-DE/splunkd/__raw");
  assert.equal(proxyPath(null), "/en-US/splunkd/__raw");
  assert.equal(splunkSource({ splunk: null }), null);
  const s = splunkSource({ user: "alice", splunk: { splunkdPath: "https://h:8000/en-US/splunkd/__raw", csrf: "k", app: "webprint" } });
  assert.equal(s.client.base, "/en-US/splunkd/__raw");
  assert.equal(s.client.ns("x"), "/en-US/splunkd/__raw/servicesNS/alice/webprint/x");
  assert.ok(!isPlanned({ earliest: 1, latest: 2 }) && isPlanned({ slices: [] }));
});

test("collect plans a bare window, streams every slice and drops a retried slice's partial chunks", async () => {
  const live = text("live.wpir.csv.gz"), extras = text("live_extras.wpir.csv.gz");
  const src = new FakeSource({ "web-00000": live, "extras-00000": extras }, { fail: { "web-00000": 1 } });
  const seen = [];
  const got = await collect(src, { earliest: BIG[0], latest: BIG[1] }, { purpose: "live", backoffMs: 1, chunkBytes: 1 << 20, progress: (p) => seen.push(p.stage) });
  assert.equal(src.planned, 1);
  assert.deepEqual(src.opened.sort(), ["extras-00000#0", "web-00000#0", "web-00000#1"]);
  assert.ok(got.slices.every((s) => s.complete));
  assert.deepEqual(seen.filter((x) => x !== "fetch"), ["plan"]);
  const want = recordsOf([live, extras]).length;
  assert.equal(recordsOf(got.texts).length, want, "every record once, none from the broken attempt");
  assert.ok(got.texts.every((t) => t.startsWith("#wp ")), "every chunk carries its slice window");
});

test("irDiagnostics counts rows and slot fill per category", () => {
  const d = irDiagnostics([text("live.wpir.csv.gz"), text("live_extras.wpir.csv.gz")]).categories;
  for (const cat of ["afd", "waf", "apim", "app"]) {
    assert.ok(d[cat].rows > 0, cat);
    for (const v of Object.values(d[cat].fill)) assert.ok(v >= 0 && v <= 1);
  }
  assert.equal(d.afd.fill.time, 1);
});

test("a Splunk plan and the same IR as files give the same report; the ladder runtime too", { timeout: 600000 }, async () => {
  const cfg = JSON.parse(readFileSync(join(DEMO, "config.json"), "utf8"));
  const files = (names) => names.map((n) => ({ name: n, data: readFileSync(join(DEMO, n)) }));
  const a = new EngineSession();
  a.setConfig({ config: cfg });
  await a.buildBaseline({ files: files(["baseline.wpir.csv.gz", "baseline_extras.wpir.csv.gz"]) });
  await a.tune({ apply: true });
  const ra = await a.detect({ files: files(["live.wpir.csv.gz", "live_extras.wpir.csv.gz"]) });
  const want = a.exportRun({ runId: ra.runId, format: "canonical" }).text;

  const rt = await Runtime.create({ caps: { cores: 1, wasmSimd: false, gpu: null, ua: {} }, P: 0, forced: "single" });
  const calls = [];
  for (const m of ["searchMany", "loo", "links"]) { const f = rt[m].bind(rt); rt[m] = (...x) => { calls.push(m); return f(...x); }; }
  try {
    const b = new EngineSession();
    b.setConfig({ config: cfg });
    const bsrc = new FakeSource({ "web-00000": text("baseline.wpir.csv.gz"), "extras-00000": text("baseline_extras.wpir.csv.gz") });
    const lsrc = new FakeSource({ "web-00000": text("live.wpir.csv.gz"), "extras-00000": text("live_extras.wpir.csv.gz") });
    await b.buildBaseline({ plan: { earliest: BIG[0], latest: BIG[1] } }, { source: bsrc, runtime: rt });
    await b.tune({ apply: true }, { runtime: rt });
    const rb = await b.detect({ plan: { earliest: BIG[0], latest: BIG[1] } }, { source: lsrc, runtime: rt });
    assert.equal(b.exportRun({ runId: rb.runId, format: "canonical" }).text, want);
    assert.deepEqual([...new Set(calls)].sort(), ["links", "loo", "searchMany"], "scoring went through the ladder");
    assert.equal(b.lastFetch.slices.length, 2);
    assert.ok(b.lastIr.categories.afd.rows > 0);
    await assert.rejects(new EngineSession().buildBaseline({ plan: { earliest: 0, latest: 1 } }), /inside Splunk Web/);
  } finally { rt.terminate(); }
});

test("the LLM prompt follows analyst.build_prompt", () => {
  assert.equal(dumpsIndent({ b: [1, 2.5, []], a: { x: "\u00e9" }, c: {} }), '{\n "a": {\n  "x": "\\u00e9"\n },\n "b": [\n  1,\n  2.5,\n  []\n ],\n "c": {}\n}');
  assert.deepEqual(scrub({ Cookie: "x", url: "/a?k=secret&b=2", list: Array.from({ length: 52 }, (_, i) => i) }),
    { url: "/a?k=&b=", list: [...Array.from({ length: 50 }, (_, i) => i), "... 2 more"] });
  const a = { session_id: "s", types: ["OUTLIER", "CAMPAIGN"], entity: "ip:192.0.2.1", campaign: { id: "K1", kill_chain: { stages: ["recon"], junk: 1 } }, junk: 1 };
  assert.equal(primaryType(a), "CAMPAIGN");
  const p = buildPrompt(a);
  assert.match(p, /The session was also flagged as: OUTLIER\./);
  assert.ok(p.includes('"kill_chain": {\n   "stages": [') && !p.includes("junk"));
});
