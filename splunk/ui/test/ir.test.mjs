// ir.js against webprint/ir.py: the shared vectors in tests/fixtures/ir/ (written by
// `python -m webprint.ir` helpers; tests/test_ir.py keeps them current).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  IrReader, parseIr, formatRow, rowToRecord, rowTime, parseTime, inWindows, readIr, decodeCell,
  makeRowFilter, HEADER, NSLOTS, SENTINEL, SCHEMA, WEB_CATS, EXTRA_SOURCES, IR_VERSION, IR_MIN,
} from "../src/engine/ir.js";
import { parseRecord } from "../src/engine/parser.js";
import { Config } from "../src/engine/config.js";

const here = dirname(fileURLToPath(import.meta.url));
const FIX = join(here, "..", "..", "..", "tests", "fixtures", "ir");
const text = readFileSync(join(FIX, "odd.wpir.csv"), "utf8");
const want = JSON.parse(readFileSync(join(FIX, "odd.records.json"), "utf8"));
const vec = JSON.parse(readFileSync(join(FIX, "vectors.json"), "utf8"));
const hasLoneSurrogate = (s) => /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s);

test("schema: 29 slots, header, every web category and extra source", () => {
  assert.equal(NSLOTS, 29);
  assert.deepEqual(HEADER, ["cat", ...Array.from({ length: 29 }, (_, i) => `f${String(i).padStart(2, "0")}`)]);
  assert.deepEqual(WEB_CATS, ["afd", "waf", "apim", "app"]);
  assert.deepEqual(EXTRA_SOURCES, ["mde_proc", "kv", "aad_audit", "aad_signin", "graph"]);
  assert.deepEqual(Object.keys(SCHEMA.web).sort(), [...WEB_CATS].sort());
});

test("rows decode to the records ir.py writes, key order included", () => {
  const { rows, meta, complete } = parseIr(text);
  assert.equal(complete, true);
  assert.deepEqual(meta, { ir: IR_VERSION, kind: "mixed" });
  assert.equal(rows.length, want.length);
  let lone = 0;
  rows.forEach((row, i) => {
    const got = rowToRecord(row);
    const w = want[i];
    if (hasLoneSurrogate(JSON.stringify(w).replace(/\\u/g, "\\u"))) { lone++; return; }
    if (Object.values(w).some((v) => typeof v === "string" && hasLoneSurrogate(v))) {
      // UTF-8 cannot carry a lone surrogate: TextDecoder replaces it (Splunk refuses the event)
      lone++;
      return;
    }
    assert.deepEqual(got, w, `row ${i}`);
    assert.deepEqual(Object.keys(got), Object.keys(w), `key order of row ${i}`);
    if (w.properties) assert.deepEqual(Object.keys(got.properties), Object.keys(w.properties));
  });
  assert.equal(lone, 1);
});

test("the reader gives the same rows however the text is split", () => {
  const whole = parseIr(text).rows;
  for (const step of [1, 2, 3, 7, 64, 1000]) {
    const rows = [];
    const r = new IrReader((x) => rows.push(x));
    for (let i = 0; i < text.length; i += step) r.push(text.slice(i, i + step));
    r.end();
    assert.deepEqual(rows, whole, `step ${step}`);
    assert.equal(r.complete, true);
  }
});

test("header order, CRLF, comments, header-less, sentinel and blank lines", () => {
  const { rows } = parseIr(text);
  const order = [...HEADER].reverse();
  const idx = order.map((h) => HEADER.indexOf(h));
  let t = "#wp {\"ir\":1}\r\n" + order.join(",") + "\r\n#wp ignored\r\n\r\n";
  for (const r of rows) t += formatRow(idx.map((k) => r[k])).replace(/\n$/, "\r\n");
  t += formatRow(idx.map((k) => (k === 0 ? SENTINEL : ""))) + "afd,after the sentinel\r\n";
  const p = parseIr(t);
  assert.deepEqual(p.rows, rows);
  assert.equal(p.complete, true);
  const bare = parseIr(rows.map(formatRow).join(""));
  assert.deepEqual(bare.rows, rows);
  assert.equal(bare.complete, false);
  assert.equal(bare.meta, null);
  // a short row is padded, a long one cut, as ir.iter_rows does
  const s = parseIr("afd,x\nwaf," + "y,".repeat(40) + "\n").rows;
  assert.equal(s[0].length, NSLOTS + 1);
  assert.equal(s[1].length, NSLOTS + 1);
  assert.equal(s[0][2], "");
});

test("quoted fields: escapes, embedded newlines and CR, text after the closing quote", () => {
  const p = parseIr('afd,"a ""b"", c\nd\re",x"y"z,"",\n');
  assert.equal(p.rows[0][1], 'a "b", c\nd\re');
  assert.equal(p.rows[0][2], 'x"y"z');
  assert.equal(p.rows[0][3], "");
  assert.equal(formatRow(["afd", 'a "b", c\nd']), 'afd,"a ""b"", c\nd"\n');
});

test("typed slots", () => {
  assert.equal(decodeCell("bool", "True"), true);
  assert.equal(decodeCell("bool", "false"), false);
  assert.equal(decodeCell("bool", "maybe"), "maybe");
  assert.deepEqual(decodeCell("headers", '[["User-Agent","a"],["user-agent","b"],["User-Agent","c"]]'),
    { "User-Agent": "a", "user-agent": "b" });
  assert.deepEqual(decodeCell("headers", '[["__proto__","x"]]')["__proto__"], "x");
  assert.equal(Object.getPrototypeOf(decodeCell("headers", '[["__proto__","x"]]')), Object.prototype);
  assert.deepEqual(decodeCell("matches", "[]"), { matches: [] });
  assert.equal(decodeCell("json", "{bad"), "{bad");
  assert.equal(decodeCell("lastseg", "shop-fd"), "shop-fd");
  assert.deepEqual(rowToRecord(["~drop", "", "", "", "", "", "2026-12-15T10:00:13Z", "", "", "kv", "extras_rejected_kv_op"]),
    { category: "AuditEvent", resourceId: "/VAULTS/" });
  assert.equal(rowToRecord(["~nope"]), null);
  assert.equal(rowToRecord([SENTINEL]), null);
});

test("parseTime equals parser.parse_time on the vectors", () => {
  for (const [s, t] of vec.times) assert.equal(parseTime(s), t, JSON.stringify(s));
});

test("row times and windows equal ir.row_time / read_ir", () => {
  const { rows } = parseIr(text);
  assert.deepEqual(rows.map((r) => rowTime(r)), vec.row_times);
  const kept = rows.map((r, i) => [r, i]).filter(([r]) => inWindows(rowTime(r), [vec.window.window])).map(([, i]) => i);
  assert.deepEqual(kept, vec.window.kept);
  const stats = {};
  const recs = readIr(text, { windows: [vec.window.window], stats });
  assert.equal(stats.ir_rows, rows.length);
  assert.equal(stats.ir_outside_window, rows.length - kept.length);
  assert.equal(recs.length, kept.length);
  // a fetched slice's own window (from its #wp line) applies too
  const sliced = readIr(`#wp {"ir":1,"window":[${vec.window.window}]}\n` + text.split("\n").slice(1).join("\n"));
  assert.equal(sliced.length, kept.length);
  const f = makeRowFilter({ windows: [[0, 1]] });
  assert.equal(f(["afd", "not a time"]), true);
});

test("IR 1 files (web resourceId slot: the last segment only) read the same but for resource_id", () => {
  assert.equal(IR_VERSION, 2);
  assert.equal(IR_MIN, 1);
  assert.equal(SCHEMA.web.afd.types.resourceid, "rid");
  const v1 = readFileSync(join(FIX, "odd.v1.wpir.csv"), "utf8");
  const a = parseIr(v1), b = parseIr(text);
  assert.deepEqual(a.meta, { ir: 1, kind: "mixed" });
  assert.equal(a.rows.length, b.rows.length);
  const cfg = new Config();
  let web = 0, ids = 0;
  a.rows.forEach((row, i) => {
    const r1 = rowToRecord(row), r2 = rowToRecord(b.rows[i]);
    if (!WEB_CATS.includes(row[0])) { assert.deepEqual(r1, r2, `extra row ${i}`); return; }
    const p1 = parseRecord(r1, cfg, {}), p2 = parseRecord(r2, cfg, {});
    if (p1 === null || p2 === null) { assert.equal(p1, p2, `row ${i}`); return; }
    web++;
    // everything the engine read before is the same; only the new whole id differs
    const strip = (x) => { const o = { ...x }; delete o.resource_id; return o; };
    assert.deepEqual(strip(p1), strip(p2), `row ${i}`);
    assert.equal(p1.resource_id, p1.resource, `row ${i}: an IR 1 id is its last segment`);
    if (p2.resource_id.startsWith("/subscriptions/")) ids++;
  });
  assert.ok(web > 5 && ids > 5, `${web} web rows, ${ids} whole ids`);
});
