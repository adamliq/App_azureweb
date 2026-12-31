// High-fidelity Threat IPs and the per-IP AI-fidelity reason list (DESIGN.md 30) against Python:
// generated/hifi_vectors.json (webprint/hvectors.py via `python -m webprint.jsexport`). Every
// case: hifi.evaluate with the allow-listed rows hidden and shown, the three export texts byte for
// byte, the per-address families and aifid.reasons of every address.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Config } from "../src/engine/config.js";
import * as H from "../src/engine/hifi.js";
import * as A from "../src/engine/aifid.js";

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(here, "..", "src", "engine", "generated", "hifi_vectors.json"), "utf-8"));
const cfgOf = (c) => (Object.keys(c.cfg || {}).length ? Config.fromDict(c.cfg) : null);
const IP_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b|[0-9a-f]{1,4}::[0-9a-f]/i;

test("hifi vectors: evaluate (hidden and shown), families and exports equal Python's", () => {
  assert.ok(V.cases.length >= 40);
  let qualified = 0;
  for (const c of V.cases) {
    const cfg = cfgOf(c);
    for (const mode of ["hide", "show"]) {
      const got = H.evaluate(structuredClone(c.report), c.threat_ips, cfg, { allowlisted: mode });
      assert.deepEqual(got, c.evaluate[mode], `${c.name} ${mode}`);
    }
    qualified += c.evaluate.hide.rows.length;
    const meta = { run: "vec", window_end: c.report.window.end };
    for (const f of H.FORMATS) assert.equal(H.exportHifi(c.evaluate.hide.rows, f, meta), c.exports[f], `${c.name} ${f}`);
    for (const r of c.report.ips.rows) assert.deepEqual(H.familiesOf(c.report, r.ip, c.threat_ips, cfg), c.families[r.ip], `${c.name} families ${r.ip}`);
  }
  assert.ok(qualified > 10);
});

test("aifid vectors: reasons of every address equal Python's; no address in any text", () => {
  for (const c of V.cases) {
    const cfg = cfgOf(c);
    for (const r of c.report.ips.rows) {
      const got = A.reasons(c.report, r.ip, cfg);
      assert.deepEqual(got, c.aifid[r.ip], `${c.name} aifid ${r.ip}`);
      for (const x of [...got.fired, ...got.not_fired, ...got.contra, ...got.missing]) assert.doesNotMatch(x.text, IP_RE);
      assert.doesNotMatch(got.next, IP_RE);
    }
  }
});

test("hifi exports: empty, file names, unknown format", () => {
  assert.equal(H.exportHifi([], "txt"), "");
  assert.equal(H.exportHifi([], "csv"), H.CSV_HEADER.join(",") + "\r\n");
  assert.equal(H.exportHifi([], "lookup"), H.LOOKUP_HEADER.join(",") + "\r\n");
  assert.equal(H.fileName("lookup", "r1"), "webprint_hifi_ips.csv");
  assert.equal(H.fileName("csv", "r1"), "r1.hifi_ips.csv");
  assert.equal(H.fileName("txt"), "webprint.hifi_ips.txt");
  assert.throws(() => H.exportHifi([], "xml"), /unknown format/);
});
