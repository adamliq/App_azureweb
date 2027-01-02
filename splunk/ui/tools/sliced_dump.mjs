#!/usr/bin/env node
// 0.1.9 (design 7, 16.1): the sliced baseline build of IR files, cell by cell, against the
// one-shot over the same records. Prints one JSON object: the cells (UTC, s0 and s1, records,
// carried rows, encoded partial and carry bytes, the carry's sha256), the build's execution
// facts (numbers only), the one-shot's and the sliced build's state digests, and whether they
// are equal. Nothing is written; no record content is printed.
//
//   node tools/sliced_dump.mjs [--cell S] [--config FILE] [--no-oneshot] IR [IR...]
//
// IR files may be gzipped (.gz). --config defaults to docs/demo/data/config.json. The exit
// status is 1 when the digests differ.
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.join(here, "..", "src", "engine");
const imp = (m) => import(path.join(SRC, m));

function args(argv) {
  const o = { cellS: null, config: path.join(here, "..", "..", "..", "docs", "demo", "data", "config.json"), oneshot: true, files: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--cell") o.cellS = Number(argv[++i]);
    else if (a === "--config") o.config = argv[++i];
    else if (a === "--no-oneshot") o.oneshot = false;
    else if (a === "-h" || a === "--help") { console.log("node tools/sliced_dump.mjs [--cell S] [--config FILE] [--no-oneshot] IR [IR...]"); process.exit(0); }
    else o.files.push(a);
  }
  if (!o.files.length) throw new Error("no IR files");
  return o;
}

async function main() {
  const o = args(process.argv.slice(2));
  const { Config } = await imp("config.js");
  const { recordsOf } = await imp("records.js");
  const { PlanBuilder } = await imp("plan.js");
  const { buildBaseline } = await imp("pipeline.js");
  const { stateDigests } = await imp("statedigest.js");
  const S = await imp("sliced.js");
  await imp("extras.js");
  await imp("patternrun.js");
  const texts = o.files.map((f) => { const b = fs.readFileSync(f); return (f.endsWith(".gz") ? zlib.gunzipSync(b) : b).toString("utf8"); });
  const cfgD = JSON.parse(fs.readFileSync(o.config, "utf8"));
  const digest = (run, cfg) => { const st = buildBaseline(run, cfg); st.settle(); return stateDigests(st); };
  const out = {};
  let t = performance.now();
  const cfg1 = Config.fromDict(cfgD);
  const { cells, recs } = S.partitionIr(texts, o.cellS ? { cellS: o.cellS } : {});
  const { run, build, fallback } = S.buildSlicedRecords(cfg1, cells, recs);
  out.sliced = { ms: Math.round(performance.now() - t), fallback, facts: build?.stats || null, storeBytes: build?.store?.bytes?.() ?? null };
  if (build?.store) {
    out.cells = cells.map((c, k) => {
      const m = build.store.meta(k), e = build.store.cells[k];
      const carry = build.carryIn(k + 1)?.bytes || null;     // the carry out of cell k
      return { k, s0: new Date(c.s0 * 1000).toISOString(), s1: new Date(c.s1 * 1000).toISOString(), records: m.records,
        sessions: m.sessions, carryRows: m.carryRows, partBytes: e.parts.reduce((s, b) => s + b.length, 0),
        carryBytes: carry?.length ?? null, carrySha: carry ? createHash("sha256").update(carry).digest("hex").slice(0, 16) : null };
    });
  }
  const sd = digest(run, cfg1);
  out.sliced.state = sd;
  if (o.oneshot) {
    t = performance.now();
    const cfg0 = Config.fromDict(cfgD);
    const pb = new PlanBuilder(cfg0, { purpose: "baseline" });
    for (const r of recordsOf(texts, { slices: true })) pb.add(r);
    const od = digest(pb.finish(), cfg0);
    out.oneshot = { ms: Math.round(performance.now() - t), state: od };
    out.equal = JSON.stringify(od) === JSON.stringify(sd);
  }
  process.stdout.write(JSON.stringify(out, null, 1) + "\n");
  if (out.equal === false) process.exitCode = 1;
}

main().catch((e) => { console.error(String(e?.stack || e)); process.exit(2); });
