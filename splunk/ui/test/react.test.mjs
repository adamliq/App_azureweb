// Reaction to failures (DESIGN.md 30) against Python: generated/react_vectors.json, written by
// `python -m webprint.jsexport` (webprint/rvectors.py). Each stream runs through the JS
// SessionAcc; xm.react and the session's react block (react.evaluate) must equal Python's, the
// packed form must give Python's two words and unpack alike, and route.payloadShape3 must give
// Python's [pshape, penc, pre-redacted] on every shape case.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { SessionAcc } from "../src/engine/aggregate.js";
import { viewOf } from "../src/engine/sessionize.js";
import { webRequest, replace } from "../src/engine/parser.js";
import { Config } from "../src/engine/config.js";
import { payloadShape3 } from "../src/engine/route.js";
import * as XM from "../src/engine/xmetrics.js";
import * as RX from "../src/engine/react.js";

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(here, "..", "src", "engine", "generated", "react_vectors.json"), "utf-8"));
const toPlain = (v) => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, toPlain(x)]))
  : Array.isArray(v) ? v.map(toPlain) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toPlain(x)])) : v);

function runStream(s) {
  const cfg = Config.fromDict(s.cfg);
  const [kind, entity, display, peers] = s.view;
  const v = viewOf(kind, entity, display, "", "", peers);
  const acc = new SessionAcc(v, s.requests[0][0], cfg);
  s.requests.forEach((row, i) => {
    const d = Object.fromEntries(V.fields.map((f, j) => [f, row[j]]));
    d.path = d.route;
    d.id = `v${i}`;
    acc.add(replace(webRequest(), d), v);
  });
  return [acc.finish(), cfg];
}

test("react vectors: every stream gives Python's xm.react and react block", () => {
  assert.ok(V.streams.length >= 40);
  for (const s of V.streams) {
    const [agg, cfg] = runStream(s);
    assert.deepEqual(toPlain(agg.xm ? agg.xm.react : null), s.xm_react, `xm.react of ${s.name}`);
    const met = XM.metrics(agg, cfg);
    assert.deepEqual(toPlain(met ? met.get("react") : null), s.react, `react of ${s.name}`);
    for (const [k, want] of Object.entries(s.expect || {})) {
      if (["family", "think", "rephrase", "follow"].includes(k)) {
        const b = k === "family" ? s.react : s.react[k];
        const got = want.includes(":") ? `${b.state ?? b.family}:${b.reason}` : k === "family" ? b.family : b.state;
        assert.equal(got, want, `${s.name}: ${k}`);
      }
    }
  }
});

test("react vectors: pack gives Python's two words, unpack its dict", () => {
  assert.ok(V.packs.length >= 20);
  for (const p of V.packs) {
    const s = V.streams.find((x) => x.name === p.name);
    assert.deepEqual(RX.pack(s.react), p.words, `pack of ${p.name}`);
    assert.deepEqual(RX.unpack(...p.words), p.unpacked, `unpack of ${p.name}`);
  }
  assert.equal(RX.unpack(0, 0), null);
  assert.deepEqual(RX.pack(null), [0, 0]);
});

test("payload shape: route.payloadShape3 equals Python on every case", () => {
  assert.ok(V.shapes.length >= 40);
  for (const c of V.shapes) assert.deepEqual(payloadShape3(c.path, c.rawq), c.out, JSON.stringify([c.path, c.rawq.slice(0, 40)]));
  // cached and uncached paths agree
  for (const c of V.shapes) assert.deepEqual(payloadShape3(c.path, c.rawq), c.out);
});

test("react config echo equals Python's", () => {
  assert.deepEqual(RX.configEcho(new Config()), V.config);
});
