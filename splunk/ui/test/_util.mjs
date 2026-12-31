// Shared helpers for builder C's node tests (vdb, compute).
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

export const HERE = dirname(fileURLToPath(import.meta.url));
export const UI = join(HERE, "..");

/** Tests that compare the JS engine with Python output that now carries the reaction-to-failures
 *  fields (webprint DESIGN.md section 30). The Python engine landed first (stage A); the JS twin
 *  and these tests' goldens follow in stage B, which removes every use of this marker. */
export const STAGE_B_PENDING = "STAGE_B_PENDING: JS twin of the reaction-to-failures engine (DESIGN.md 30) lands in stage B";

export function pythonOk() {
  try {
    execFileSync("python3", ["-c", "import numpy, webprint.store"], { cwd: join(UI, "..", ".."), stdio: "ignore" });
    return true;
  } catch { return false; }
}

export function tmp(prefix = "wp-c-") { return mkdtempSync(join(tmpdir(), prefix)); }

export function runPy(script, args) {
  return execFileSync("python3", [join(HERE, script), ...args], { cwd: join(UI, "..", ".."), encoding: "utf8", maxBuffer: 1 << 28 });
}

export function readTree(dir, base = "") {
  const out = {};
  for (const name of readdirSync(join(dir, base)).sort()) {
    const rel = base ? `${base}/${name}` : name;
    if (statSync(join(dir, rel)).isDirectory()) Object.assign(out, readTree(dir, rel));
    else out[rel] = new Uint8Array(readFileSync(join(dir, rel)));
  }
  return out;
}

/** Python's json floats: "nan" / "inf" / "-inf" strings back to numbers. */
export function dec(x) {
  if (x === "nan") return NaN;
  if (x === "inf") return Infinity;
  if (x === "-inf") return -Infinity;
  if (Array.isArray(x)) return x.map(dec);
  if (x && typeof x === "object") return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, dec(v)]));
  return x;
}

/** Seeded PRNG (mulberry32). */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Random unit sparse rows (Zipf-like columns, many duplicates and ties). */
export function randomRows(r, n, dim = 64, { dupFrac = 0.3, maxNnz = 12 } = {}) {
  const rows = [], protos = [];
  for (let i = 0; i < n; i++) {
    if (protos.length && r() < dupFrac) { rows.push(protos[Math.floor(r() * protos.length)]); continue; }
    const nnz = 1 + Math.floor(r() * maxNnz);
    const cols = new Set();
    for (let j = 0; j < nnz; j++) cols.add(Math.min(dim - 1, Math.floor(1 / Math.pow(r() + 1e-9, 0.8)) - 1 + Math.floor(r() * 3)));
    const cs = [...cols].sort((a, b) => a - b);
    const vs = cs.map(() => [1, 2, 3, r()][Math.floor(r() * 4)]);
    const nrm = Math.hypot(...vs);
    const row = { cols: Int32Array.from(cs), vals: Float32Array.from(vs.map((v) => v / nrm)) };
    rows.push(row);
    if (r() < 0.3) protos.push(row);
  }
  return rows;
}

import { Worker as NodeWorker } from "node:worker_threads";

/** A Pool spawner over worker_threads (same protocol as browser workers). */
export function nodeSpawner() {
  const url = new URL("./_node_worker.mjs", import.meta.url);
  return (name) => {
    const w = new NodeWorker(url, { workerData: { name } });
    const ad = {
      postMessage: (m, t) => w.postMessage(m, t),
      set onmessage(f) { w.removeAllListeners("message"); w.on("message", (d) => f({ data: d })); },
      set onerror(f) { w.removeAllListeners("error"); w.on("error", (e) => f(e)); },
      terminate: () => w.terminate(),
    };
    return ad;
  };
}
