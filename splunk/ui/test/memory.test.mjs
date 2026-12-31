// T-MEM (splunk/PERFORMANCE.md "Memory guard"): baseline -> tune -> Analyse (detail) -> canonical
// export on the 100 000-record bench IR (bench/gen_ir.sh, cached under the bench's folder) must
// finish inside the old-space ceiling of test/fixtures/mem_ceiling.json with the golden sha; and
// three Analyses in a row keep the retained heap flat (S5: earlier runs are released). The child
// is the main isolate of a fresh node, where --max-old-space-size is a hard limit, as in a tab.
// The flood case (O5, O6'): the demo IR with 3 000 identical novel sessions (bench/flood_ir.mjs,
// report cap 100) fits in FIX.flood.ceilMB with the golden sha of the report made before O5/O6'.
// Skipped without python (the IR generator) or with WP_SKIP_TMEM=1.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { STAGE_B_PENDING } from "./_util.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const UI = join(HERE, "..");
const FIX = JSON.parse(readFileSync(join(HERE, "fixtures", "mem_ceiling.json"), "utf8"));
const BASE = process.env.WP_TMEM_IR_BASE || join(tmpdir(), "webprint-bench-ir");
const DIR = join(BASE, String(FIX.records));

function fixture() {
  if (process.env.WP_SKIP_TMEM === "1") return "WP_SKIP_TMEM=1";
  if (existsSync(join(DIR, "live.wpir.csv.gz")) && existsSync(join(DIR, "config.json"))) return null;
  const r = spawnSync("bash", [join(UI, "bench", "gen_ir.sh"), String(FIX.records), BASE, "--split"], { encoding: "utf8", timeout: 900_000 });
  return r.status === 0 && existsSync(join(DIR, "live.wpir.csv.gz")) ? null : `no bench IR (gen_ir.sh: ${(r.stderr || r.error?.message || "").slice(-200)})`;
}
const why = fixture();
const fit = (args) => spawnSync(process.execPath, [...args, join(UI, "bench", "mem_fit.mjs"), DIR, ...args.extra || []], { encoding: "utf8", timeout: 1_200_000 });

test(`T-MEM: baseline, tune, Analyse and export fit in ${FIX.ceilMB} MB of old space with the golden sha`, { skip: STAGE_B_PENDING, timeout: 1_500_000 }, () => {
  const a = [`--max-old-space-size=${FIX.ceilMB}`];
  a.extra = ["--export"];
  const r = fit(a);
  assert.equal(r.status, 0, `did not fit in ${FIX.ceilMB} MB: ${(r.stderr || "").split("\n").filter(Boolean).slice(-3).join(" | ")}`);
  const out = JSON.parse(r.stdout.trim().split("\n").pop());
  assert.equal(out.sessions, FIX.sessions);
  assert.equal(out.sha, FIX.sha256, "the report is the golden one");
});

test(`T-MEM: ${FIX.detects} Analyses in a row keep the retained heap within ${FIX.retainedGrowthMax * 100} % (earlier runs released)`, { skip: why || false, timeout: 1_500_000 }, () => {
  const a = ["--expose-gc"];
  a.extra = ["--detects", String(FIX.detects), "--gc"];
  const r = fit(a);
  assert.equal(r.status, 0, r.stderr);
  const { retainedMB } = JSON.parse(r.stdout.trim().split("\n").pop());
  // [after baseline+tune, after Analyse 1, 2, 3]: two runs are kept, so 3 holds what 2 held
  const [, , two, three] = retainedMB;
  assert.ok(three <= two * (1 + FIX.retainedGrowthMax), `retained ${retainedMB.join(" → ")} MB`);
});

const FLOOD = FIX.flood;
const floodDir = join(tmpdir(), `webprint-tmem-flood-${FLOOD.sessions}-${FLOOD.maxAnomalies}`);
function floodFixture() {
  if (process.env.WP_SKIP_TMEM === "1") return "WP_SKIP_TMEM=1";
  if (!existsSync(join(UI, "..", "..", "docs", "demo", "data", "live.wpir.csv.gz"))) return "no demo IR";
  if (existsSync(join(floodDir, "config.json"))) return null;
  const r = spawnSync(process.execPath, [join(UI, "bench", "flood_ir.mjs"), floodDir, String(FLOOD.sessions), "--max-anomalies", String(FLOOD.maxAnomalies)], { encoding: "utf8", timeout: 300_000 });
  return r.status === 0 ? null : `flood_ir.mjs: ${(r.stderr || "").slice(-200)}`;
}
const whyFlood = floodFixture();

test(`T-MEM flood: ${FLOOD.sessions} identical novel sessions fit in ${FLOOD.ceilMB} MB with the golden sha (O5, O6')`, { skip: STAGE_B_PENDING, timeout: 1_500_000 }, () => {
  const r = spawnSync(process.execPath, [`--max-old-space-size=${FLOOD.ceilMB}`, join(UI, "bench", "mem_fit.mjs"), floodDir, "--export"], { encoding: "utf8", timeout: 1_200_000 });
  assert.equal(r.status, 0, `did not fit in ${FLOOD.ceilMB} MB: ${(r.stderr || "").split("\n").filter(Boolean).slice(-3).join(" | ")}`);
  const out = JSON.parse(r.stdout.trim().split("\n").pop());
  assert.equal(out.sessions, FLOOD.totalSessions);
  assert.equal(out.sha, FLOOD.sha256, "the report is the golden one");
});
