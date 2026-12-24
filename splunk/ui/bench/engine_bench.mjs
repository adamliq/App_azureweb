#!/usr/bin/env node
// Engine stage benchmark in Node (splunk/PERFORMANCE.md): the engine worker's own session
// (engine/index.js EngineSession: streaming ingest -> build baseline -> tune -> detect --detail
// -> canonical export), each call split by the engine's progress events, with the V8 heap after
// it and the sha256 of the canonical report export. The digest is the parity anchor: an
// optimisation must not change it, and bench/pipeline_bench.cjs prints the same digest for the
// same data on every rung in Chromium.
//
//   node --expose-gc bench/engine_bench.mjs --dir DIR [--json OUT]
//   node --cpu-prof bench/engine_bench.mjs --dir DIR        (a profile of the same run)
//
// DIR holds baseline.wpir.csv[.gz], baseline_extras.wpir.csv[.gz], live.wpir.csv[.gz],
// live_extras.wpir.csv[.gz] and optionally config.json (bench/gen_ir.sh --split writes them).
// Scoring runs in-process (no compute ladder): the rungs are measured in the browser.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const DIR = arg("dir");
if (!DIR) { console.error("usage: engine_bench.mjs --dir DIR [--json OUT]"); process.exit(2); }

const { EngineSession } = await import(path.join(here, "..", "src", "engine", "index.js"));

const files = (base) => {
  const out = [];
  for (const n of [base, `${base}_extras`]) {
    for (const f of [`${n}.wpir.csv.gz`, `${n}.wpir.csv`]) {
      const p = path.join(DIR, f);
      if (fs.existsSync(p)) { const b = fs.readFileSync(p); out.push({ name: f, data: b.buffer.slice(b.byteOffset, b.byteOffset + b.length) }); break; }
    }
  }
  return out;
};
const cfgPath = path.join(DIR, "config.json");
const cfg = fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, "utf8")) : {};

const heapMB = () => { globalThis.gc?.(); return Math.round(process.memoryUsage().heapUsed / 2 ** 20); };
const stages = [];
async function timed(name, f) {
  const sub = [];
  let prev = performance.now(), prevName = "start";
  const step = (s) => {
    const label = s && typeof s === "object" ? s.stage : s;
    if (label === "ingest" || label === prevName || label === undefined) return;   // v2 steps repeat their stage
    const n = performance.now();
    sub.push([prevName, Math.round(n - prev)]);
    prev = n; prevName = label;
  };
  const a = performance.now();
  const r = await f(step);
  const b = performance.now();
  sub.push([prevName, Math.round(b - prev)]);
  stages.push({ stage: name, ms: Math.round(b - a), heapMB: heapMB(), sub });
  const s = stages.at(-1);
  console.error(`${name.padEnd(16)} ${String(s.ms).padStart(8)} ms  heap ${String(s.heapMB).padStart(5)} MB   ${sub.length > 1 ? sub.map(([k, v]) => `${k} ${v}`).join(", ") : ""}`);
  return r;
}

const sess = new EngineSession();
sess.setConfig({ config: cfg });
const t0 = performance.now();
await timed("buildBaseline", (step) => sess.buildBaseline({ files: files("baseline") }, { step }));
const tres = await timed("tune", () => sess.tune({ apply: true }));
const det = await timed("detect", (step) => sess.detect({ files: files("live"), detail: true }, { step }));
const exp = await timed("export", () => sess.exportRun({ format: "canonical" }));
const total = Math.round(performance.now() - t0);
const sha = crypto.createHash("sha256").update(exp.text).digest("hex");
const out = { dir: DIR, node: process.version, totalMs: total, report_sha256: sha, sessions: det.sessions,
  anomalies: det.anomalies, tuneQueries: tres.queries, stages };
console.error(`total ${total} ms  sessions ${det.sessions}  anomalies ${det.anomalies}  sha ${sha}`);
if (arg("json")) fs.writeFileSync(arg("json"), JSON.stringify(out, null, 1) + "\n");
console.log(JSON.stringify(out));
