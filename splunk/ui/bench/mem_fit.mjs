// Does baseline -> tune -> Analyse (EngineSession, the files path) fit in a given old-space limit?
// Run in the main isolate, where --max-old-space-size is a hard limit (a fatal out-of-memory, as
// in a tab). T-MEM (test/memory.test.mjs) runs it at the ceiling of test/fixtures/mem_ceiling.json;
// by hand it finds the smallest limit (splunk/PERFORMANCE.md "Memory guard"):
//   node --max-old-space-size=MB bench/mem_fit.mjs DIR [--export [--export-text]] [--detects N] [--gc]
//     -> exit 0 and one JSON line {ok, sessions, ms, sha?, retainedMB?} if it fits
//   node bench/mem_fit.mjs DIR --search LO HI [--export]   (bisection, 32 MB steps)
// DIR holds baseline.wpir.csv.gz, baseline_extras.wpir.csv.gz, live.wpir.csv.gz,
// live_extras.wpir.csv.gz and config.json (bench/gen_ir.sh RECORDS OUT --split).
// --gc (with node --expose-gc) reports the heap retained after each Analyse. --export digests the
// canonical report in the engine (exportRun as "sha256", the demo badge's path: O1, streamed);
// --export-text makes the one string first, as before the streamed exports.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const dir = argv[0];
const arg = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : d; };
if (!dir) { console.error("usage: mem_fit.mjs DIR [--export] [--detects N] [--gc] | DIR --search LO HI"); process.exit(2); }

if (argv.includes("--search")) {
  const i = argv.indexOf("--search");
  let lo = Number(argv[i + 1]), hi = Number(argv[i + 2]);
  const rest = argv.filter((x, k) => k > 0 && (k < i || k > i + 2) && x !== "--search");
  const ok = (mb) => spawnSync(process.execPath, [`--max-old-space-size=${mb}`, fileURLToPath(import.meta.url), dir, ...rest], { stdio: "ignore" }).status === 0;
  if (!ok(hi)) { console.log(`does not fit in ${hi} MB`); process.exit(1); }
  while (hi - lo > 32) { const mid = Math.round((lo + hi) / 2); if (ok(mid)) hi = mid; else lo = mid; }
  console.log(JSON.stringify({ minOldSpaceMB: hi, failsAtMB: lo }));
  process.exit(0);
}

const { EngineSession } = await import(path.join(HERE, "..", "src", "engine", "index.js"));
const files = (base) => [`${base}.wpir.csv.gz`, `${base}_extras.wpir.csv.gz`].filter((f) => fs.existsSync(path.join(dir, f)))
  .map((f) => { const b = fs.readFileSync(path.join(dir, f)); return { name: f, data: b.buffer.slice(b.byteOffset, b.byteOffset + b.length) }; });
const sess = new EngineSession();
const cfgPath = path.join(dir, "config.json");
sess.setConfig({ config: fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, "utf8")) : {} });
const t0 = performance.now();
const mb = () => { globalThis.gc?.(); globalThis.gc?.(); return Math.round(process.memoryUsage().heapUsed / 2 ** 20); };
await sess.buildBaseline({ files: files("baseline") });
await sess.tune({ apply: true });
const retained = argv.includes("--gc") ? [mb()] : null;
let r = null, sha = null;
for (let i = 0; i < Math.max(1, Number(arg("detects", 1)) || 1); i++) {
  r = await sess.detect({ files: files("live"), detail: true });
  if (i === 0 && argv.includes("--export")) {
    sha = argv.includes("--export-text") ? crypto.createHash("sha256").update(sess.exportRun({ runId: r.runId, format: "canonical" }).text).digest("hex")
      : sess.exportRun({ runId: r.runId, format: "canonical", as: "sha256" }).sha256;
  }
  if (retained) retained.push(mb());
}
const out = { ok: true, sessions: r.sessions, ms: Math.round(performance.now() - t0) };
if (sha !== null) out.sha = sha;
if (retained) out.retainedMB = retained;
console.log(JSON.stringify(out));
