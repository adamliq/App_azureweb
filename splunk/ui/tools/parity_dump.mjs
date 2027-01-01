#!/usr/bin/env node
// The JS side of the parity test (DESIGN.md 16.3): run the browser engine on IR files exactly
// as `python -m webprint.ir run` runs the Python engine, and write what the test compares.
//
//   node tools/parity_dump.mjs --dir DATA --out OUT [--config FILE] [--baseline a,b]
//        [--live a,b] [--set key=JSON ...] [--learn] [--no-detail] [--no-tune-apply] [--stages]
//        [--target-ip X ...] [--live-window a,b] [--ir-rewrite FROM=TO ...]
//        [--context-input FILE] [--no-baseline] [--allowlist FILE ...] [--state-digest FILE]
//
// --state-digest writes the canonical digests of the tuned baseline state (engine/
// statedigest.js stateDigests with records) as JSON: tests/test_js_parity.py test_state_digest
// compares them with webprint/statedigest.py.
// --target-ip (repeatable, commas allowed) runs a targeted detect (splunk/DESIGN.md 22), as
// `python -m webprint.ir run --target-ip`; --live-window (epoch seconds) is ir.run's live_window.
// --no-baseline (needs --target-ip) is `ir run --no-baseline`: the target from the live window
// alone, with no baseline built or tuned (splunk/DESIGN.md 22.12).
// --ir-rewrite replaces a literal text in every IR file before the run (the IPv6 parity case).
// --context-input is `ir run --context-input`: a Splunk context input v1 (DESIGN.md 28) feeds
// its guarded ip_intel entries to the detect run and attaches report.context.
// --allowlist (repeatable, merged in order) is `ir run --allowlist`: the IP allow-list (DESIGN.md
// 29) applied after the analyst.
//
// DATA may hold a demo manifest.json (file lists and config are read from it). OUT receives:
//   report.json   canonical report (ir.canonical)      tune.json  canonical tune output
//   results.json  canonical results when the report keeps them in a separate file
//   summary.json  {report_sha256, sessions, anomalies, ms}
// and with --stages: aggs_baseline.jsonl, aggs_live.jsonl (SessionAgg.to_dict, in run order),
// fingerprints.jsonl (baseline fingerprints: text, signals, tokens, features), vectors.jsonl
// (baseline rows: columns and float32 bit patterns), so the first diverging object can be found.

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const E = path.join(here, "..", "src", "engine");
const imp = (m) => import(path.join(E, m));

function args(argv) {
  const o = { set: [], detail: true, tuneApply: true, learn: false, stages: false, target: [],
    liveWindow: null, rewrite: [], contextInput: null, useBaseline: true, allowlist: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => argv[++i];
    if (a === "--dir") o.dir = val();
    else if (a === "--out") o.out = val();
    else if (a === "--config") o.config = val();
    else if (a === "--baseline") o.baseline = val().split(",").filter(Boolean);
    else if (a === "--live") o.live = val().split(",").filter(Boolean);
    else if (a === "--set") o.set.push(val());
    else if (a === "--learn") o.learn = true;
    else if (a === "--no-detail") o.detail = false;
    else if (a === "--no-tune-apply") o.tuneApply = false;
    else if (a === "--stages") o.stages = true;
    else if (a === "--no-baseline") o.useBaseline = false;
    else if (a === "--target-ip") o.target.push(val());
    else if (a === "--live-window") o.liveWindow = val().split(",").map(Number);
    else if (a === "--baseline-window") o.baselineWindow = val().split(";").map((w) => w.split(",").map(Number));
    else if (a === "--baseline-sampling") o.baselineSampling = JSON.parse(val());
    else if (a === "--context-input") o.contextInput = val();
    else if (a === "--allowlist") o.allowlist.push(val());
    else if (a === "--state-digest") o.stateDigest = val();
    else if (a === "--ir-rewrite") { const v = val(), i = v.indexOf("="); o.rewrite.push([v.slice(0, i), v.slice(i + 1)]); }
    else throw new Error(`unknown argument ${a}`);
  }
  if (!o.dir || !o.out) throw new Error("usage: parity_dump.mjs --dir DATA --out OUT [options]");
  if (!o.useBaseline && !o.target.length) throw new Error("--no-baseline needs --target-ip");
  if (!o.useBaseline && (o.baseline || o.stages || o.learn)) throw new Error("--no-baseline cannot be used with --baseline, --stages or --learn");
  return o;
}

const readText = (p) => {
  const b = fs.readFileSync(p);
  return (b[0] === 0x1f && b[1] === 0x8b ? zlib.gunzipSync(b) : b).toString("utf8");
};

async function main() {
  const o = args(process.argv.slice(2));
  const { runIr } = await imp("run.js");
  const { canonical } = await imp("pyjson.js");
  await imp("patternrun.js");
  const man = fs.existsSync(path.join(o.dir, "manifest.json"))
    ? JSON.parse(fs.readFileSync(path.join(o.dir, "manifest.json"), "utf8")) : {};
  const baseline = o.useBaseline ? o.baseline || man.baseline : [];
  const live = o.live || man.live;
  if ((o.useBaseline && !baseline) || !live) throw new Error("no baseline/live files (pass --baseline and --live)");
  const cfgPath = o.config || (man.config ? path.join(o.dir, man.config) : null);
  const cfg = cfgPath ? JSON.parse(fs.readFileSync(cfgPath, "utf8")) : {};
  for (const s of o.set) {
    const i = s.indexOf("=");
    cfg[s.slice(0, i)] = JSON.parse(s.slice(i + 1));
  }
  const rewrite = (t) => o.rewrite.reduce((x, [a, b]) => x.split(a).join(b), t);
  const rd = (names) => names.map((n) => rewrite(readText(path.isAbsolute(n) ? n : path.join(o.dir, n))));
  fs.mkdirSync(o.out, { recursive: true });
  let contextInput = null;
  if (o.contextInput) {
    const { loadInputText } = await imp("context.js");
    const v = loadInputText(fs.readFileSync(o.contextInput, "utf8"));
    contextInput = v.input;
  }
  let allowlist = null;
  if (o.allowlist.length) {
    const { loadAll } = await imp("allowlist.js");
    allowlist = loadAll(o.allowlist.map((p) => ({ name: path.basename(p), data: fs.readFileSync(p) }))).entries;
  }
  let digests = null;
  const onState = o.stateDigest ? (st) => { digests = SD.stateDigests(st, { records: true }); } : null;
  const SD = o.stateDigest ? await imp("statedigest.js") : null;
  const t0 = Date.now();
  const res = await runIr({ onState, allowlist, contextInput, cfg, baseline: rd(baseline), live: rd(live), tuneApply: o.tuneApply,
    learn: o.learn, detail: o.detail, liveWindow: o.liveWindow, baselineWindow: o.baselineWindow || null, baselineSampling: o.baselineSampling || null,
    target: o.target.length ? o.target.join(",") : null, useBaseline: o.useBaseline });
  const ms = Date.now() - t0;
  const rep = canonical(res.report);
  fs.writeFileSync(path.join(o.out, "report.json"), rep);
  fs.writeFileSync(path.join(o.out, "tune.json"), canonical(res.tune));
  if (res.results) fs.writeFileSync(path.join(o.out, "results.json"), canonical(res.results));
  fs.writeFileSync(path.join(o.out, "summary.json"), JSON.stringify({
    report_sha256: crypto.createHash("sha256").update(rep).digest("hex"),
    sessions: res.report.sessions, anomalies: res.report.anomalies.length, ms }, null, 1) + "\n");
  if (digests) fs.writeFileSync(o.stateDigest, JSON.stringify(digests) + "\n");
  if (o.stages) await stages(o, cfg, rd(baseline), rd(live), canonical);
}

/** Stage dumps: aggregates of both runs, baseline fingerprints and vectors */
async function stages(o, cfgDict, btexts, ltexts, canonical) {
  const { Config } = await imp("config.js");
  const { recordsOf } = await imp("records.js");
  const { runPlan } = await imp("plan.js");
  const { aggToDict } = await imp("aggregate.js");
  const { fromAggsFirstUse, ProfileStore } = await imp("baseline.js");
  const { fingerprintAgg, docFreq, learnStopTokens } = await imp("fingerprint.js");
  const { HashingEmbedder } = await imp("embed.js");
  const cfg = Config.fromDict(cfgDict);
  const write = (name, lines) => fs.writeFileSync(path.join(o.out, name), lines.map((l) => l + "\n").join(""));
  const brun = runPlan([...recordsOf(btexts)], cfg, { purpose: "baseline" });
  write("aggs_baseline.jsonl", [...brun].map((a) => canonical(aggToDict(a))));
  const lrun = runPlan([...recordsOf(ltexts)], cfg, { purpose: "detect" });
  write("aggs_live.jsonl", [...lrun].map((a) => canonical(aggToDict(a))));
  // baseline fingerprints in partition order, as engine._fprint_part computes them
  if (brun.first_use === null) brun.first_use = fromAggsFirstUse(brun, cfg);
  const fps = [], df = new Map();
  for (const part of brun.parts) {
    const ps = new ProfileStore(cfg);
    ps.window_start = brun.window ? brun.window[0] : null;
    const fr = new ProfileStore(cfg);
    fr.site_via = new Map([...brun.site_via].map(([k, v]) => [k, [...v]]));
    ps.frontedOverride = (s) => fr.fronted(s);
    for (const a of brun.iterPart(part)) {
      const fp = fingerprintAgg(a, ps, cfg, null, brun.first_use);
      ps.update(a);
      docFreq(df, fp.tokens);
      fps.push(fp);
    }
  }
  write("fingerprints.jsonl", fps.map((fp) => canonical(fp.toDict())));
  const emb = new HashingEmbedder(2048, learnStopTokens(df, fps.length, cfg));
  write("vectors.jsonl", fps.map((fp) => {
    const r = emb.embedOne(fp.tokens);
    const bits = new Uint32Array(r.vals.buffer, r.vals.byteOffset, r.vals.length);
    return JSON.stringify({ session_id: fp.session_id, indices: [...r.cols], bits: [...bits] });
  }));
}

main().catch((e) => { console.error(e && e.stack ? e.stack : e); process.exit(1); });
