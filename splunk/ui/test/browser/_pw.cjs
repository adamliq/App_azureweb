// Shared Playwright setup for builder C's browser specs (run with node --test; the playwright
// library comes from splunk/ui/node_modules, or PLAYWRIGHT_MODULE, or the system install).
"use strict";
const path = require("node:path");
const { serve } = require("./server.cjs");

function loadPlaywright() {
  const tries = [process.env.PLAYWRIGHT_MODULE, "playwright", "/opt/node-tools/node_modules/playwright"].filter(Boolean);
  for (const t of tries) { try { return require(t); } catch { /* next */ } }
  return null;
}

const pw = loadPlaywright();
const GPU_FLAGS = ["--enable-unsafe-webgpu", "--enable-features=Vulkan", "--use-angle=swiftshader", "--use-webgpu-adapter=swiftshader"];

async function launch({ gpu = true, args = [] } = {}) {
  return pw.chromium.launch({ headless: true, args: [...(gpu ? GPU_FLAGS : []), ...args] });
}

/** Open the harness with URL switches; resolves when the engine is up. */
async function openHarness(browser, base, query = "", { timeout = 120000, context = null, userAgent = null } = {}) {
  const ctx = context || await browser.newContext(userAgent ? { userAgent } : {});
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.goto(`${base}/test/browser/harness.html${query}`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout });
  const err = await page.evaluate(() => window.__webprintError || null);
  if (err) throw new Error(`harness failed: ${err}\n${errors.join("\n")}`);
  return { page, ctx, errors };
}

const call = (page, method, args = {}) => page.evaluate(([m, a]) => window.__webprint.client.call(m, a), [method, args]);

// Stage A of the reaction-to-failures work (webprint DESIGN.md 30) changed the Python engine and
// the demo goldens first; the browser engine follows in stage B, which removes this marker. Until
// then a parity badge must read "differs" and a canonical digest must not equal Python's (strict,
// like pytest's xfail(strict=True): the checks fail as soon as the engines agree again).
const STAGE_B_PENDING = "STAGE_B_PENDING: JS twin of the reaction-to-failures engine (DESIGN.md 30) lands in stage B";
const parityRe = (re) => (STAGE_B_PENDING ? /differs from the Python engine/ : re);
function assertParityDigest(assert, actual, expected, msg) {
  if (STAGE_B_PENDING) assert.notEqual(actual, expected, `${msg} (${STAGE_B_PENDING})`);
  else assert.equal(actual, expected, msg);
}

module.exports = { pw, launch, openHarness, call, serve, GPU_FLAGS, ROOT: path.join(__dirname, "..", ".."),
  STAGE_B_PENDING, parityRe, assertParityDigest };

/** The self-test digest computed in Node (JS kernels, in-process, memory storage). */
async function referenceSelftest(params) {
  const { pathToFileURL } = require("node:url");
  const src = path.join(__dirname, "..", "..", "src");
  const { Runtime } = await import(pathToFileURL(path.join(src, "compute/ladder.js")).href);
  const { selftest } = await import(pathToFileURL(path.join(src, "compute/selftest.js")).href);
  const { MemoryFs } = await import(pathToFileURL(path.join(src, "vdb/fs.js")).href);
  const rt = await Runtime.create({ caps: { cores: 1, wasmSimd: false, gpu: null, ua: {} }, P: 0, forced: "single" });
  try { return await selftest(rt, new MemoryFs(), params); } finally { rt.terminate(); }
}

/** Append one result line to test/browser/out/<name>.jsonl (timings for PERFORMANCE.md). */
function record(name, obj) {
  const fs = require("node:fs");
  const dir = path.join(__dirname, "out");
  fs.mkdirSync(dir, { recursive: true });
  fs.appendFileSync(path.join(dir, `${name}.jsonl`), JSON.stringify({ at: new Date().toISOString(), ...obj }) + "\n");
}

module.exports.referenceSelftest = referenceSelftest;
module.exports.record = record;
