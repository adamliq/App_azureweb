// The browser's "Copy LLM prompt" against analyst.build_prompt: reads a report (JSON or .gz)
// and the Python prompts of its anomalies (python -m webprint.promptexport --vectors REPORT),
// prints the number of anomalies and differences as JSON, exits 1 on any difference.
//
//   node tools/prompt_check.mjs REPORT VECTORS.json
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { buildPrompt, primaryType } from "../src/engine/prompt.js";
import { pyLoads } from "../src/engine/pyjson.js";

const [reportPath, vectorsPath] = process.argv.slice(2);
let raw = readFileSync(reportPath);
if (raw[0] === 0x1f && raw[1] === 0x8b) raw = gunzipSync(raw);
const report = pyLoads(raw.toString("utf8"));
const want = JSON.parse(readFileSync(vectorsPath, "utf8"));
const anomalies = report.anomalies || [];
const diffs = [];
anomalies.forEach((a, i) => {
  const type = primaryType(a);
  if (!want[i] || type !== want[i].type || buildPrompt(a, type, report.sampling?.baseline ?? null) !== want[i].prompt) diffs.push(a.session_id);
});
if (want.length !== anomalies.length) diffs.push(`count ${anomalies.length} != ${want.length}`);
console.log(JSON.stringify({ anomalies: anomalies.length, differ: diffs.length, first: diffs.slice(0, 5) }));
process.exit(diffs.length ? 1 : 0);
