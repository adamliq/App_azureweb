#!/usr/bin/env node
// The Node side of the state-digest comparison (0.1.8 stage C, test/browser/statedigest.spec.cjs):
// build a baseline exactly as the page does (EngineSession: setConfig, buildBaseline on the
// files, tune --apply) and print the canonical digests of the state (engine/statedigest.js) as
// JSON, with one digest per store row and per profile, and the research walk digests.
//
//   node tools/state_digest.mjs --dir DATA            (DATA/manifest.json: config, baseline)
//   node tools/state_digest.mjs --config FILE --files a.wpir.csv[,b...] [--builds 2]
//
// --builds N builds N baselines in this process and prints the digests of each (the walk
// digest with the store's identity counters differs from build to build; the canonical one
// does not). Run it with TZ=... to check the time zone does not reach the state.
import fs from "node:fs";
import path from "node:path";
import { EngineSession } from "../src/engine/index.js";
import { stateDigests, walkDigests } from "../src/engine/statedigest.js";

const argv = process.argv.slice(2);
const opt = (k, d = null) => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : d; };

export async function buildDigests({ config, files, tuneApply = true, builds = 1 }) {
  const out = [];
  for (let b = 0; b < builds; b++) {
    const s = new EngineSession();
    s.setConfig({ config });
    await s.buildBaseline({ files, name: "digest" });
    await s.tune({ apply: tuneApply });
    const d = stateDigests(s.state, { records: true });
    d.walk = { names: walkDigests(s.state), noNames: walkDigests(s.state, { names: false }),
      content: walkDigests(s.state, { names: false, skip: ["cfg", "uid", "version"] }) };
    out.push(d);
  }
  return out;
}

async function main() {
  const dir = opt("dir");
  let config, names, tuneApply = true;
  if (dir) {
    const man = JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"));
    config = man.config ? JSON.parse(fs.readFileSync(path.join(dir, man.config), "utf8")) : {};
    names = man.baseline.map((n) => path.join(dir, n));
    if (man.flow && man.flow.tune_apply === false) tuneApply = false;
  } else {
    config = opt("config") ? JSON.parse(fs.readFileSync(opt("config"), "utf8")) : {};
    names = String(opt("files", "")).split(",").filter(Boolean);
  }
  if (!names.length) throw new Error("usage: state_digest.mjs --dir DATA | --config FILE --files a,b [--builds N]");
  const files = names.map((p) => { const b = fs.readFileSync(p); return { name: path.basename(p), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.length) }; });
  const res = await buildDigests({ config, files, tuneApply, builds: Number(opt("builds", 1)) });
  process.stdout.write(JSON.stringify({ tz: Intl.DateTimeFormat().resolvedOptions().timeZone, node: process.versions.node, v8: process.versions.v8, builds: res }) + "\n");
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
