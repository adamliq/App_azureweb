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
  IOC_SLOT, CISA_KEY, SLICE_CATEGORY,
} from "../src/engine/ir.js";
import { defaultMatcher, status as cisaStatus } from "../src/engine/cisa.js";
import { parseRecord } from "../src/engine/parser.js";
import "../src/engine/extras.js";   // registers the extras parser
import { Config } from "../src/engine/config.js";

const here = dirname(fileURLToPath(import.meta.url));
const FIX = join(here, "..", "..", "..", "tests", "fixtures", "ir");
const text = readFileSync(join(FIX, "odd.wpir.csv"), "utf8");
const want = JSON.parse(readFileSync(join(FIX, "odd.records.json"), "utf8"));
const vec = JSON.parse(readFileSync(join(FIX, "vectors.json"), "utf8"));
const hasLoneSurrogate = (s) => /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s);

test("schema: 30 slots (f29 = the CISA cell), header, every web category and extra source", () => {
  assert.equal(NSLOTS, 30);
  assert.equal(IOC_SLOT, 29);
  assert.equal(CISA_KEY, "webprintCisa");
  assert.equal(SLICE_CATEGORY, "webprint:slice");
  assert.deepEqual(HEADER, ["cat", ...Array.from({ length: 30 }, (_, i) => `f${String(i).padStart(2, "0")}`)]);
  assert.deepEqual(WEB_CATS, ["afd", "waf", "apim", "app", "agw", "agwf"]);
  assert.deepEqual(EXTRA_SOURCES, ["mde_proc", "kv", "aad_audit", "aad_signin", "graph", "aks_audit", "dns"]);
  assert.deepEqual(Object.keys(SCHEMA.web).sort(), [...WEB_CATS].sort());
});

test("rows decode to the records ir.py writes, key order included", () => {
  const { rows, meta, complete, endTag } = parseIr(text);
  assert.equal(complete, true);
  const tag = defaultMatcher().tag;
  assert.deepEqual(meta, { cisa: { state: "on", tables: [tag] }, ir: IR_VERSION, kind: "mixed" });
  assert.equal(endTag, tag);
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
  assert.equal(IR_VERSION, 4);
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
    // everything the engine read before is the same; only the new whole id differs (and, IR 4,
    // the header-name set and presence bits of the names IR 1 did not carry)
    const strip = (x) => { const o = { ...x }; delete o.resource_id; delete o.hset; delete o.hpres; return o; };
    assert.deepEqual(strip(p1), strip(p2), `row ${i}`);
    assert.equal(p1.resource_id, p1.resource, `row ${i}: an IR 1 id is its last segment`);
    if (p2.resource_id.startsWith("/subscriptions/")) ids++;
  });
  assert.ok(web > 5 && ids > 5, `${web} web rows, ${ids} whole ids`);
});

test("IR 2 files (no f29) read as IR 3 without the CISA key; the slice record carries \"\"", () => {
  const v2 = readFileSync(join(FIX, "odd.v2.wpir.csv"), "utf8");
  const a = parseIr(v2), b = parseIr(text);
  assert.deepEqual(a.meta, { ir: 2, kind: "mixed" });
  assert.equal(a.complete, true);
  assert.equal(a.endTag, "");
  assert.equal(a.rows.length, b.rows.length);
  a.rows.forEach((row, i) => {
    assert.equal(row.length, NSLOTS + 1, `row ${i} padded`);
    const r2 = rowToRecord(row), r3 = rowToRecord(b.rows[i]);
    // IR 4 adds header names with presence only ("1" / "") and the App Service cookie presence
    const KEEP = ["user-agent", "x-forwarded-for", "x-azure-ref", "referer"];
    const strip = (x) => {
      const o = { ...x };
      delete o[CISA_KEY];
      delete o.cookie;
      if (o.requestheaders && typeof o.requestheaders === "object") {
        o.requestheaders = Object.fromEntries(Object.entries(o.requestheaders).filter(([k]) => KEEP.includes(k.toLowerCase())));
      }
      return o;
    };
    assert.deepEqual(strip(r2), strip(r3), `row ${i}`);
    if (r2 && CISA_KEY in r2) assert.equal(r2[CISA_KEY], "", `row ${i}: an IR 2 row has no stored cell`);
  });
  // read_ir(slices=True): one slice record per complete text, after its rows
  const recs = readIr([v2, text], { slices: true });
  const sl = recs.filter((r) => r.category === SLICE_CATEGORY);
  assert.deepEqual(sl, [{ category: SLICE_CATEGORY, [CISA_KEY]: "" }, { category: SLICE_CATEGORY, [CISA_KEY]: defaultMatcher().tag }]);
  assert.equal(recs[recs.length - 1].category, SLICE_CATEGORY);
  assert.equal(readIr(v2.replace(/~end[^\n]*\n?$/, ""), { slices: true }).some((r) => r.category === SLICE_CATEGORY), false);
  // the parser counts them (no record, no row) and the status says why it is partial
  const cfg = new Config(), stats = {};
  for (const r of recs) parseRecord(r, cfg, stats);
  assert.equal(stats.cisa_slices_on, 1);
  assert.equal(stats.cisa_slices_untagged, 1);
  assert.match(cisaStatus(defaultMatcher(), stats), /^partial: .*IR v1\/v2 slices/);
});

test("the ~end row: f29 is the tag, \"off\" for the _nocisa searches; rows keep their stored cell", () => {
  const head = HEADER.join(",") + "\n";
  const end = (t) => formatRow([SENTINEL, ...Array(IOC_SLOT).fill(""), t]);
  assert.equal(parseIr(head + end("off")).endTag, "off");
  assert.equal(parseIr(head + end("c261455@000000000000")).endTag, "c261455@000000000000");
  assert.equal(parseIr(head).endTag, null);
  const stats = {}, cfg = new Config();
  for (const r of readIr(head + end("off"), { slices: true })) parseRecord(r, cfg, stats);
  assert.equal(stats.cisa_slices_off, 1);
  assert.equal(stats.records || 0, 0);
});

test("vectors.json cisa: the IR cell of each raw record, stored-key validation, slice tags (ir.cisa_vectors)", (t) => {
  const c = vec.cisa;
  if (!c) return t.skip("vectors.json has no cisa section yet");
  const m = defaultMatcher();
  assert.equal(c.table, m.tag);
  const raw = JSON.parse(readFileSync(join(FIX, "..", "cisa", "vectors.json"), "utf8"));
  const byName = new Map(raw.cases.map((x) => [x.name, x]));
  let n = 0;
  for (const k of c.cases) {
    if (k.cell === null || k.drop) continue;
    const r = byName.get(k.name);
    assert.equal(m.cell(r.record, k.source), k.cell, k.name);
    n++;
  }
  assert.ok(n > 20, `${n} cells compared`);
  for (const [x, ids, st] of c.validate) assert.deepEqual(m.validate(x), [ids, st], x);
  for (const [x, k] of c.slices) {
    const st = {};
    parseRecord({ category: SLICE_CATEGORY, [CISA_KEY]: x }, new Config(), st);
    assert.equal(st[`cisa_slices_${k}`], 1, JSON.stringify(x));
  }
});
