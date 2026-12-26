// engine/allowlist.js (DESIGN.md section 29) against webprint/allowlist.py: the vectors of
// tests/fixtures/ir/vectors.json "allowlist" (tests/test_ir.py keeps them current), the limits,
// and the untrusted-input rules (prototype pollution, formula escaping).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import * as AL from "../src/engine/allowlist.js";
import { canonical as canon } from "../src/engine/pyjson.js";
import { finish } from "../src/engine/ipstats.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..", "..", "..");
const VECTORS = join(ROOT, "tests", "fixtures", "ir", "vectors.json");
const V = existsSync(VECTORS) ? JSON.parse(readFileSync(VECTORS, "utf8")).allowlist : null;

const input = (inp) => {
  if (inp.hex !== undefined) return Uint8Array.from(inp.hex.match(/../g) || [], (h) => parseInt(h, 16));
  if (inp.json !== undefined) return JSON.parse(inp.json);
  return inp.text;
};

test("vectors: messages and limits equal Python", (t) => {
  if (!V) return t.skip("vectors.json has no allowlist section");
  assert.deepEqual({ ...AL.MESSAGES }, V.messages);
  assert.deepEqual({ MAX_BYTES: AL.MAX_BYTES, MAX_LINES: AL.MAX_LINES, MAX_LINE_BYTES: AL.MAX_LINE_BYTES,
    MAX_ENTRIES: AL.MAX_ENTRIES, REASON_MAX: AL.REASON_MAX, REPORT_MAX: AL.REPORT_MAX,
    CONFLICTS_MAX: AL.CONFLICTS_MAX, MIN_PREFIX: { ...AL.MIN_PREFIX }, BROAD_PREFIX: { ...AL.BROAD_PREFIX } }, V.limits);
});

test("vectors: parse equals Python on every case", (t) => {
  if (!V) return t.skip("vectors.json has no allowlist section");
  for (const c of V.parse) {
    const got = AL.parseText(input(c.input), c.format, c.name);
    assert.equal(canon(got), canon(c.result), `${c.name}: ${JSON.stringify(c.input).slice(0, 80)}`);
  }
});

test("vectors: csv cells, expiry, threat list digest", (t) => {
  if (!V) return t.skip("vectors.json has no allowlist section");
  for (const [c, want] of V.csv_cell) assert.equal(AL.csvCell(c), want, JSON.stringify(c));
  for (const [x, want] of V.expires) assert.equal(AL.expiresEpoch(x), want, JSON.stringify(x));
  for (const [x, want] of V.threat_list_digest) assert.equal(AL.threatListDigest(x), want);
});

test("vectors: canonical, digest, export bytes and merge diffs", (t) => {
  if (!V) return t.skip("vectors.json has no allowlist section");
  for (const c of V.export) {
    assert.deepEqual(AL.canonical(c.entries), c.canonical);
    assert.equal(AL.digest(c.entries), c.digest);
    for (const f of AL.FORMATS) assert.equal(AL.exportText(c.entries, f, "webprint test"), c[f], f);
  }
  for (const c of V.merge) assert.equal(canon(AL.merge(c.current, c.incoming, c.mode)), canon(c.result), c.mode);
});

const THEN = {
  _then_ctx(r) {
    for (const row of r.ips.rows) if (row.ip === "198.51.100.5") row.ctx = { ti: { hit: true } };
    AL.finalize(r);
  },
  _then_reapply(r, entries) { AL.apply(r, entries, null); },
  _then_clear(r) { AL.apply(r, [], null); },
};

test("vectors: apply and finalize of hand-built reports equal Python", (t) => {
  if (!V) return t.skip("vectors.json has no allowlist section");
  const ventries = V.apply[0].entries;
  for (const c of V.apply) {
    const r = JSON.parse(c.report);
    AL.apply(r, c.entries, c.threat_ips);
    if (c.then) THEN[c.then](r, ventries);
    assert.equal(canon(r), c.out, c.name);
  }
});

test("apply: idempotent, and an empty list restores the report", (t) => {
  if (!V) return t.skip("vectors.json has no allowlist section");
  const c = V.apply[0];
  const r = JSON.parse(c.report);
  const before = canon(r);
  AL.apply(r, c.entries, c.threat_ips);
  const once = canon(r);
  AL.apply(r, c.entries, c.threat_ips);
  assert.equal(canon(r), once);
  AL.finalize(r);
  assert.equal(canon(r), once);
  AL.apply(r, [], null);
  assert.equal(canon(r), before);
  AL.apply(r, null, null);
  assert.equal(canon(r), before);
  const t0 = JSON.parse(c.report);
  finish(t0);
  assert.equal(canon(t0), before, "the vector report is already finished");
});

test("untrusted JSON: prototype pollution is refused and Object.prototype untouched", () => {
  const before = Object.getOwnPropertyNames(Object.prototype).sort().join();
  const r1 = AL.parseText('{"__proto__": {"polluted": 1}, "version": 1, "entries": []}', null, "a.json");
  assert.deepEqual(r1.errors.map((e) => e.code), ["forbidden_key"]);
  const r2 = AL.parseText('{"version": 1, "entries": [{"constructor": {"prototype": {"polluted": 1}}}]}', null, "a.json");
  assert.deepEqual(r2.errors.map((e) => e.code), ["json"], "nested deeper than 3 levels");
  const r3 = AL.parseText('{"version": 1, "entries": [{"ip": "203.0.113.5", "__proto__": "x"}, {"constructor": null}]}', null, "a.json");
  assert.deepEqual(r3.errors.map((e) => e.code), ["forbidden_key", "forbidden_key"]);
  assert.equal(r3.entries.length, 0);
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.getOwnPropertyNames(Object.prototype).sort().join(), before);
  for (const e of AL.parseText('{"version":1,"entries":[{"ip":"203.0.113.5","reason":"x"}]}').entries) {
    assert.equal(Object.getPrototypeOf(e), Object.prototype);
    assert.deepEqual(Object.keys(e), ["net", "reason", "expires", "added"]);
  }
});

test("limits: size, lines and entries", () => {
  const big = new Uint8Array(AL.MAX_BYTES + 1).fill(0x20);
  assert.deepEqual(AL.parseText(big).errors.map((e) => e.code), ["too_large"]);
  assert.deepEqual(AL.parseText("x".repeat(AL.MAX_BYTES + 1)).errors.map((e) => e.code), ["too_large"]);
  assert.deepEqual(AL.parseText("\n".repeat(AL.MAX_LINES + 1), "txt").errors.map((e) => e.code), ["too_many_lines"]);
  const many = [];
  for (let i = 0; i <= AL.MAX_ENTRIES; i++) many.push(`10.${(i >> 8) & 255}.${i & 255}.1`);
  assert.deepEqual(AL.parseText(many.join("\n") + "\n", "txt").errors.map((e) => e.code), ["too_many"]);
  const ok = many.slice(0, AL.MAX_ENTRIES);
  const r = AL.parseText(ok.join("\n"), "txt");
  assert.equal(r.entries.length, AL.MAX_ENTRIES);
  assert.equal(r.errors.length, 0);
  const m = AL.merge(r.entries, [{ net: "203.0.113.1/32", reason: "", expires: null, added: null }]);
  assert.deepEqual(m.errors.map((e) => e.code), ["too_many"]);
  assert.equal(m.entries.length, AL.MAX_ENTRIES);
  const js = JSON.stringify({ version: 1, entries: many.map((ip) => ({ ip })) });
  assert.deepEqual(AL.parseText(js, "json").errors.map((e) => e.code), ["too_many"]);
});

test("export: a formula reason is escaped and re-imports to the same reason", () => {
  const e = [{ net: "203.0.113.7/32", reason: '=HYPERLINK("x")', expires: null, added: null }];
  const csv = AL.exportText(e, "csv");
  assert.equal(csv, 'ip,reason,expires\r\n203.0.113.7,"\'=HYPERLINK(""x"")",\r\n');
  assert.deepEqual(AL.parseText(csv, null, "w.csv").entries, e);
  for (const f of ["txt", "json"]) assert.deepEqual(AL.parseText(AL.exportText(e, f), null, `w.${f}`).entries, e);
});
