#!/usr/bin/env node
// Writes src/ui/tables.gen.json: the names the views label things with (signal kinds, the
// pattern library, kill-chain stages, attack stages, extra sources, step symbols), taken from
// the Python engine so the UI and the engine never disagree. Run after changing those tables in
// webprint/; test/ui.test.mjs fails while the file is stale.
//
//   node tools/ui_tables.mjs            (write)
//   node tools/ui_tables.mjs --check    (exit 1 if the file differs)
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(dirname(fileURLToPath(import.meta.url)));
const repo = join(here, "..", "..");
const out = join(here, "src", "ui", "tables.gen.json");

const PY = `
import json
from webprint.fingerprint import SIGNAL_KINDS
from webprint.patterns import LIBRARY, LIBRARY_VERSION
from webprint.config import KILL_CHAIN, STAGES, EXTRA_CATEGORIES, STEP_SYMBOLS
from webprint.catalogue import SIGNAL_IDS, WEB_SOURCES
print(json.dumps({
  "signal_kinds": list(SIGNAL_KINDS),
  "signal_catalogue": {k: list(v) for k, v in sorted(SIGNAL_IDS.items())},
  "library_version": LIBRARY_VERSION,
  "library": [{"id": p.id, "name": p.name, "family": p.family, "mitre": list(p.mitre),
               "catalogue": list(p.catalogue), "note": p.note or ""} for p in LIBRARY],
  "kill_chain": list(KILL_CHAIN), "stages": list(STAGES),
  "extra_sources": list(EXTRA_CATEGORIES), "web_sources": list(WEB_SOURCES),
  "step_symbols": list(STEP_SYMBOLS),
}, sort_keys=True, indent=1))
`;

export function generate() {
  return execFileSync(process.env.PYTHON || "python3", ["-c", PY], { cwd: repo, encoding: "utf8" });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const text = generate();
  if (process.argv.includes("--check")) {
    const cur = existsSync(out) ? readFileSync(out, "utf8") : "";
    if (cur !== text) { console.error(`${out} is stale; run node tools/ui_tables.mjs`); process.exit(1); }
    console.log("tables.gen.json is current");
  } else {
    writeFileSync(out, text);
    console.log(`wrote ${out}`);
  }
}
