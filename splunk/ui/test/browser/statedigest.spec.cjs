// 0.1.8 stage C (design 10.3, R28): the baseline state built in Chromium equals the one built in
// Node, byte for byte, by the canonical state digest (src/engine/statedigest.js). The page runs
// the real engine worker on rungs js, single and auto, from src/ and from the shipped minified
// bundle, in UTC and in Asia/Kolkata; Node builds the same fixtures in child processes with
// TZ=UTC and TZ=Asia/Kolkata. Fixtures: the demo IR, the agw demo IR and a 200k-record
// synthetic IR generated here (test/mock/mocksplunk.mjs Week, deleted afterwards).
//
// The research digest (a walk of the live object graph) differed between Node and the Chromium
// bench for the store and the patterns. That walk is recorded too, to keep the diagnosis
// checkable: with class names it differs for the bundle (esbuild names self-referencing classes
// `_Grow`, `_PatternState`; the minifier renames every class), without names it still differs
// by SparseStore.uid (a per-worker counter of stores created), and without names and the
// store's identity counters it is equal everywhere. No state content differs.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { pathToFileURL } = require("node:url");
const { pw, launch, openHarness, serve, record, ROOT } = require("./_pw.cjs");

const DEMO = path.join(ROOT, "..", "..", "docs", "demo", "data");
const PAGES = path.join(ROOT, "..", "app", "webprint", "appserver", "static", "pages");
const SYNTH_EVENTS = Number(process.env.WP_DIGEST_SYNTH || 200000);

async function synthFixture(dir) {
  const { Week, IR_HEADER, END_ROW } = await import(pathToFileURL(path.join(ROOT, "test", "mock", "mocksplunk.mjs")).href);
  const w = new Week({ events: SYNTH_EVENTS, days: 2 });
  const a = w.t0, b = w.t0 + 2 * 86400;
  const { segs, rows } = w.segments(a, b);
  const fd = fs.openSync(path.join(dir, "synth.wpir.csv"), "w");
  fs.writeSync(fd, `#wp ${JSON.stringify({ ir: 4, kind: "web", purpose: "baseline", window: [a, b] })}\n${IR_HEADER}\n`);
  let buf = "";
  for (const r of w.rows(segs, 0, rows)) { buf += r.text + "\n"; if (buf.length > 1 << 20) { fs.writeSync(fd, buf); buf = ""; } }
  fs.writeSync(fd, buf + END_ROW + "\n");
  fs.closeSync(fd);
  fs.copyFileSync(path.join(DEMO, "config.json"), path.join(dir, "config.json"));
  return rows;
}

const nodeDigest = (args, tz) => JSON.parse(execFileSync(process.execPath, [path.join(ROOT, "tools", "state_digest.mjs"), ...args],
  { cwd: ROOT, env: { ...process.env, TZ: tz }, maxBuffer: 1 << 28 }).toString("utf8")).builds[0];

const PARTS = ["meta", "profiles", "popularity", "store", "stop_tokens", "patterns", "state"];
function sameDigests(got, ref, what) {
  const bad = PARTS.filter((p) => got[p] !== ref[p]);
  if (!bad.length) return;
  const at = {};
  for (const k of ["store", "profiles"]) {
    const a = got.records[k], b = ref.records[k];
    let i = 0;
    while (i < Math.min(a.length, b.length) && a[i] === b[i]) i++;
    if (i < a.length || a.length !== b.length) at[k] = `first differing record ${i} of ${a.length} (Node ${b.length})`;
  }
  assert.fail(`${what}: parts ${bad.join(", ")} differ from Node; ${JSON.stringify(at)}`);
}

test("the baseline state digest is the same in Node and Chromium (rungs, bundle, time zones)", { skip: !pw && "playwright unavailable", timeout: 1800000 }, async (t) => {
  if (!fs.existsSync(path.join(DEMO, "manifest.json"))) { t.skip("no demo IR"); return; }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wp-statedigest-"));
  const srv = await serve({ extraRoots: { "/demo/": DEMO, "/synth/": tmp, ...(fs.existsSync(path.join(PAGES, "engine.host.mjs")) ? { "/pages/": PAGES } : {}) } });
  const browser = await launch({ gpu: false });
  try {
    const records = await synthFixture(tmp);
    const FIX = {
      demo: { dir: "/demo/", config: "config.json", files: JSON.parse(fs.readFileSync(path.join(DEMO, "manifest.json"), "utf8")).baseline, args: ["--dir", DEMO] },
      agw: { dir: "/demo/agw/", config: "config.json", files: JSON.parse(fs.readFileSync(path.join(DEMO, "agw", "manifest.json"), "utf8")).baseline, args: ["--dir", path.join(DEMO, "agw")] },
      synth: { dir: "/synth/", config: "config.json", files: ["synth.wpir.csv"], args: ["--config", path.join(tmp, "config.json"), "--files", path.join(tmp, "synth.wpir.csv")] },
    };
    // Node in UTC and in Asia/Kolkata (R28 H7): the same digests
    const ref = {};
    for (const [name, f] of Object.entries(FIX)) {
      const utc = nodeDigest(f.args, "UTC"), ist = nodeDigest(f.args, "Asia/Kolkata");
      sameDigests(ist, utc, `${name}: Node TZ=Asia/Kolkata vs TZ=UTC`);
      ref[name] = utc;
    }
    const VARIANTS = [
      { id: "src js UTC", q: "?wp_rung=js", tz: "UTC" },
      { id: "src single Asia/Kolkata", q: "?wp_rung=single", tz: "Asia/Kolkata" },
      { id: "src auto UTC", q: "", tz: "UTC" },
      { id: "src auto Asia/Kolkata", q: "", tz: "Asia/Kolkata" },
      { id: "bundle auto UTC", q: "?wp_base=/pages/", tz: "UTC", bundle: true },
    ];
    for (const v of VARIANTS) {
      await t.test(v.id, { skip: v.bundle && !fs.existsSync(path.join(PAGES, "engine.host.mjs")) && "no built bundle (node build.mjs)" }, async () => {
        const ctx = await browser.newContext({ timezoneId: v.tz });
        try {
          const { page, errors } = await openHarness(browser, srv.url, v.q, { context: ctx });
          const info = await page.evaluate(() => ({ tz: Intl.DateTimeFormat().resolvedOptions().timeZone, ua: navigator.userAgent }));
          for (const [name, f] of Object.entries(FIX)) {
            const got = await page.evaluate(async (fx) => {
              const c = window.__webprint.client;
              const files = await Promise.all(fx.files.map(async (n) => ({ name: n, data: await (await fetch(fx.dir + n)).arrayBuffer() })));
              await c.call("setConfig", { config: await (await fetch(fx.dir + fx.config)).json() });
              await c.call("buildBaseline", { files, name: "digest", mode: "replace" });
              await c.call("tune", { apply: true });
              const st = await c.call("status");
              return { d: await c.call("stateDigest", { records: true, walk: true }), rung: st.ladder.rung };
            }, f);
            sameDigests(got.d, ref[name], `${name} on ${v.id} (${got.rung})`);
            const r = ref[name].walk, w = got.d.walk;
            // the diagnosis: without class names and identity counters the walk is equal too
            assert.deepEqual(w.content, r.content, `${name} on ${v.id}: the content walk`);
            const differs = (k) => Object.keys(r[k]).filter((p) => r[k][p] !== w[k][p]);
            record("statedigest", { variant: v.id, fixture: name, rung: got.rung, tz: info.tz, state: got.d.state,
              storeRows: got.d.records.store.length, profiles: got.d.records.profiles.length,
              walkNamesDiffer: differs("names"), walkNoNamesDiffer: differs("noNames"), ...(name === "synth" ? { synthRecords: records } : {}) });
          }
          assert.deepEqual(errors.filter((e) => !/favicon/.test(e)), []);
        } finally { await ctx.close(); }
      });
    }
  } finally {
    await browser.close(); await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
