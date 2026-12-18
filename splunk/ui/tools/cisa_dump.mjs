#!/usr/bin/env node
// The JS side of the CISA matcher parity test (tests/test_js_parity.py): every line of IN is a
// JSON object {source, record}; OUT gets one JSON line per input with what engine/cisa.js makes
// of it (Matcher.evaluate, cell, ipsetHit, validate of the cell, info of the ioc), in the shape
// webprint/cisa.py's side of the test writes. A line {summary: [[ioc, src, ts, authorized], ...],
// split} instead gets the engine summaries of those requests (SummaryAcc, mergeSummary of the
// two halves at `split`, ipAdd / ipMerge / ipRow, catalogueRefs, anomalyCisa, episodeCisa,
// unionCisa, qualifies).
//
//   node tools/cisa_dump.mjs IN.jsonl OUT.jsonl
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const C = await import(path.join(here, "..", "src", "engine", "cisa.js"));
const { defaultMatcher } = C;
const { pyLoads, dumps } = await import(path.join(here, "..", "src", "engine", "pyjson.js"));

const [inp, out] = process.argv.slice(2);
const m = defaultMatcher();
const lines = [];
for (const line of fs.readFileSync(inp, "utf8").split("\n")) {
  if (!line) continue;
  const doc = pyLoads(line);
  if (doc.summary) { lines.push(dumps(summaries(doc), { sortKeys: true })); continue; }
  const { source, record } = doc;
  const r = m.evaluate(record, source);
  const cell = m.cell(record, source);
  const inf = r.ioc ? m.info(r.ioc, source) : null;
  lines.push(dumps({
    slot: r.slot, roles: r.roles, ioc: r.ioc, strength: r.strength, clause: r.clause, attributed: r.attributed,
    shared_egress: r.shared_egress, claimed: r.claimed, qualifies: r.qualifies, cell, ipset_hit: m.ipsetHit(record, source),
    validate: m.validate(cell),
    info: inf ? { cats: inf.cats, ids: inf.ids, strength: inf.strength, clause: inf.clause } : null,
  }, { sortKeys: true }));
}
fs.writeFileSync(out, lines.join("\n") + "\n");

function summaries({ summary, split, cap }) {
  const acc = (items) => {
    const a = new C.SummaryAcc(m, cap);
    for (const [ioc, src, ts, au] of items) a.add(ioc, src, Number(ts), au);
    return a.toDict();
  };
  const whole = acc(summary);
  const a = acc(summary.slice(0, split)), b = acc(summary.slice(split));
  const merged = C.mergeSummary(a, b, m, cap);
  const t1 = C.ipAdd(C.ipAdd(C.ipNew(), a), b);
  const t2 = C.ipMerge(C.ipMerge(null, C.ipAdd(C.ipNew(), a)), C.ipAdd(C.ipNew(), b));
  return { whole, merged, row: C.ipRow(t1), row2: C.ipRow(t2), tally: C.ipJson(t1),
           refs: C.catalogueRefs(whole), anomaly: whole ? C.anomalyCisa(whole) : null,
           episode: C.episodeCisa(whole), union: C.unionCisa([C.episodeCisa(a), C.episodeCisa(b)]),
           qualifies: C.qualifies(whole), strength: C.summaryStrength(whole), role: C.summaryRole(whole) };
}
