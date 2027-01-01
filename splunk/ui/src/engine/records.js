// IR rows -> the flat records parser.js reads, as ir.row_to_record builds them in Python, but
// with Python's JSON types kept (pyLoads: integral floats and big ints stay distinguishable),
// since the Python engine reads them back from JSON with those types.

import { SCHEMA, DROP, IOC_SLOT, CISA_KEY } from "./ir.js";
import { pyLoads } from "./pyjson.js";
import { lower } from "./pystr.js";

const SLOTS = new Map();
for (const [cat, d] of Object.entries(SCHEMA.web)) {
  SLOTS.set(cat, { category: d.category, web: true,
    slots: d.fields.map((f) => ({ name: f, level: "", type: d.types[f] || "" })) });
}
for (const [cat, d] of Object.entries(SCHEMA.extras)) {
  SLOTS.set(cat, { category: d.category, web: false,
    slots: d.slots.map((s) => ({ name: s.name, level: s.level, type: s.type || "" })) });
}
// fresh: the slot is the first of its level to write its key (and the key is not the record's
// own "category"), so a plain store is setdefault's result without the own-property test
for (const t of SLOTS.values()) {
  const seen = new Set(["category", "__proto__"].map((k) => `:${k}`));
  for (const sl of t.slots) {
    const key = `${sl.level === "p" ? "p" : ""}:${sl.name}`;
    sl.fresh = !seen.has(key) && sl.name !== "__proto__";
    seen.add(key);
  }
}

// O2 (splunk/PERFORMANCE.md "Memory guard"): a cell the reader cuts out of a text piece is a V8
// sliced string (13 characters or more) that keeps the whole piece alive for as long as the
// record sits in the shuffle. Every text cell of 13+ characters is therefore either interned
// (one flat copy per distinct value, shared: resource ids, user agents, hosts) or copied flat
// (values that hardly repeat: tracking references, times). Each slot starts interned and turns
// to copying when most of its first values are new. Only string identity changes, never a value,
// so records, reports and their bytes are the same.
let SLOT_IX = 0;
for (const t of SLOTS.values()) for (const sl of t.slots) sl.ix = SLOT_IX++;
const SHORT = 13;               // V8 copies shorter substrings itself
const PROBE = 512;              // values a slot is watched for before it may switch to copying

/** A fresh flat (sequential) copy of a string; never a slice of its parent. */
export const flatCopy = (s) => JSON.parse(JSON.stringify(s));

/** Per-ingest string table of recordOf (bounded: cleared when full; at most `max` entries). */
export class Interner {
  constructor(max = 65536) {
    this.map = new Map();
    this.max = max;
    this.seen = new Uint32Array(SLOT_IX);
    this.miss = new Uint32Array(SLOT_IX);
    this.copy = new Uint8Array(SLOT_IX);    // 1: the slot copies instead of interning
    this.last = new Array(SLOT_IX).fill(""); // each slot's last value (a run of equal values skips the table)
  }

  cell(ix, s) {
    if (s.length < SHORT) return s;
    if (this.copy[ix]) return flatCopy(s);
    const l = this.last[ix];
    if (l === s) { this.seen[ix]++; return l; }
    const m = this.map;
    let v = m.get(s);
    if (v !== undefined) { this.seen[ix]++; this.last[ix] = v; return v; }
    v = flatCopy(s);
    this.last[ix] = v;
    if (m.size >= this.max) m.clear();
    m.set(v, v);
    const n = ++this.seen[ix], k = ++this.miss[ix];
    if (n >= PROBE && k * 2 > n) this.copy[ix] = 1;
    return v;
  }
}

function setdefault(o, k, v) {
  if (Object.hasOwn(o, k)) return;
  // a plain store is the same own data property for every key but "__proto__" (the only
  // accessor of Object.prototype), and much cheaper than defineProperty per slot
  if (k === "__proto__") Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
  else o[k] = v;
}

// the typed slots that are plain text (ir._decode): rid, lastseg, present ("1"), path (0.1.7)
const TEXT_TYPES = new Set(["lastseg", "rid", "present", "path"]);

/** ir._decode with Python types */
export function decodeTyped(type, s) {
  if (TEXT_TYPES.has(type)) return s;     // text (ir.js decodeCell)
  if (type === "bool") {
    const k = lower(s);
    return Object.hasOwn(SCHEMA.bools, k) ? SCHEMA.bools[k] : s;
  }
  if (type === "agwdata") return { data: s };
  let v;
  try { v = pyLoads(s[0] === "\ufeff" ? s.slice(1) : s); } catch { return s; }
  if (type === "matches") return { matches: v };
  if (type === "headers") {
    if (!Array.isArray(v)) return v;
    const h = {};
    for (const pair of v) {
      if (Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string") setdefault(h, pair[0], pair[1]);
    }
    return h;
  }
  return v;
}

/** ir.row_to_record with Python value types; null for the sentinel and unknown codes.
 * `it` (an Interner): text cells come out flat (O2), not slices of the row's text piece. */
export function recordOf(row, it = null) {
  const cat = row[0];
  const t = SLOTS.get(cat);
  if (t) {
    const rec = { category: t.category };
    const props = t.web ? null : {};
    const sl = t.slots;
    for (let k = 0; k < sl.length; k++) {
      const s = row[k + 1];
      if (!s) continue;
      const slot = sl[k];
      // a typed cell is parsed into new strings, except the text types (lastseg, rid, present, path)
      const v = slot.type && !TEXT_TYPES.has(slot.type) ? decodeTyped(slot.type, s) : it ? it.cell(slot.ix, s) : s;
      if (slot.fresh) (slot.level === "p" ? props : rec)[slot.name] = v;
      else setdefault(slot.level === "p" ? props : rec, slot.name, v);
    }
    if (props) rec.properties = props;
    // IR 3: the CISA cell as the record key (present = evaluated before projection, never
    // re-matched on the reduced record; "" = no hit, or an IR 1/2 row: no f29)
    if (IOC_SLOT !== null) rec[CISA_KEY] = row[IOC_SLOT + 1] || "";
    return rec;
  }
  if (cat === DROP) {
    const key = row[SCHEMA.drop.key_slot + 1] || "";
    const stub = Object.hasOwn(SCHEMA.drop.stubs, key) ? SCHEMA.drop.stubs[key] : null;
    return stub ? { ...stub } : null;
  }
  return null;
}

import { IrReader, makeRowFilter } from "./ir.js";
import { SLICE_CATEGORY } from "./cisa.js";

/**
 * One IR file (or Splunk chunk) -> typed flat records, pushed as text pieces split anywhere:
 * the streaming form of recordsOf (windows applied and counted as ir.read_ir does).
 * `onRow(row)` (optional) sees every raw row first, for the IR diagnostics.
 *
 *   const rr = new RecordReader((rec) => ...);  rr.push(piece); ...; rr.end();
 */
export class RecordReader {
  constructor(onRecord, { windows = null, stats = null, onRow = null, slices = false, interner = undefined } = {}) {
    this.onRecord = onRecord;
    this.slices = slices;
    // null: cells stay slices of the text (tests of the reader alone); default: a reader's own table
    const it = interner === undefined ? new Interner() : interner;
    let filter = null;
    const r = this.reader = new IrReader((row) => {
      if (onRow) onRow(row);
      filter ??= makeRowFilter({ windows, meta: r.meta, stats });
      if (!filter(row)) return;
      const rec = recordOf(row, it);
      if (rec === null) { if (stats) stats.ir_unknown_rows = (stats.ir_unknown_rows || 0) + 1; return; }
      onRecord(rec);
    });
  }
  push(text) { this.reader.push(text); }
  end() {
    this.reader.end();
    // read_ir(slices=True): a complete input ends with one record carrying its ~end f29 (the
    // table tag, "off", or "" for IR 1/2), from which the parser counts cisa_slices_*
    if (this.slices && this.reader.complete) this.onRecord({ category: SLICE_CATEGORY, [CISA_KEY]: this.reader.endTag });
  }
}

/** IR text(s) -> typed flat records, windows applied and counted as ir.read_ir does. */
export function recordsOf(texts, { windows = null, stats = null, slices = false } = {}) {
  const out = [];
  for (const text of Array.isArray(texts) ? texts : [texts]) {
    const rr = new RecordReader((rec) => out.push(rec), { windows, stats, slices });
    rr.push(text);
    rr.end();
  }
  return out;
}
