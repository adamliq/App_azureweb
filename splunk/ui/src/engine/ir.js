// The IR between Splunk and the engine (splunk/DESIGN.md sections 4 and 7.3): the CSV rows
// `webprint_ir_web` / `webprint_ir_extras` export, read back into the flat diagnostic records
// the parser reads. The port of webprint/ir.py (iter_rows, row_to_record, row_time, read_ir);
// tests/fixtures/ir/odd.wpir.csv and odd.records.json are the shared vectors.
//
// A row is an array [cat, f00, ..., f28] of strings ("" = absent). The tables come from
// ir_schema.json, which `python -m webprint.ir schema` generates; nothing here is hand-copied.
import SCHEMA from "./ir_schema.json" with { type: "json" };

export { SCHEMA };
export const IR_VERSION = SCHEMA.ir;
/** The oldest IR this engine reads (IR 1 holds the last segment of a web resourceId only) */
export const IR_MIN = 1;
export const NSLOTS = SCHEMA.slots;
/** IR 3: the CISA indicator slot (f29) of every row; null with an IR 2 schema. Its cell is ""
 * or "<prefix>@<digest12>|<ids>", the text of the record key `webprintCisa`; on the `~end` row
 * it holds the table tag, or "off" when the page ran the `_nocisa` searches (design 11.2). */
export const IOC_SLOT = Number.isInteger(SCHEMA.ioc_slot) ? SCHEMA.ioc_slot : null;
export const CISA_KEY = SCHEMA.ioc_key || "webprintCisa";
export const SLICE_CATEGORY = SCHEMA.slice_category || "webprint:slice";
export const HEADER = Object.freeze([...SCHEMA.header]);
export const SENTINEL = SCHEMA.sentinel;
export const DROP = SCHEMA.drop.code;
const WIDTH = NSLOTS + 1;
const N_TIME = SCHEMA.time_slots;

// cat -> [{name, level ("" web | "p" | "r"), type}] in slot order, and the record category
const SLOTS = new Map();
for (const [cat, d] of Object.entries(SCHEMA.web)) {
  SLOTS.set(cat, { category: d.category, web: true,
    slots: d.fields.map((f) => ({ name: f, level: "", type: d.types[f] || "" })) });
}
for (const [cat, d] of Object.entries(SCHEMA.extras)) {
  SLOTS.set(cat, { category: d.category, web: false,
    slots: d.slots.map((s) => ({ name: s.name, level: s.level, type: s.type || "" })) });
}
export const WEB_CATS = Object.freeze([...SCHEMA.web_cats]);
export const EXTRA_SOURCES = Object.freeze([...SCHEMA.extra_sources]);

// ------------------------------------------------------------------------------- CSV

const COMMA = 44, QUOTE = 34, LF = 10, CR = 13;

/**
 * Streaming RFC 4180 reader for IR text: quoted fields with "" escapes and embedded newlines,
 * CRLF or LF line ends, `#wp ` comment lines at a record start (the first one is the file's
 * metadata), a header row in any column order (or none: positional), and the `~end` sentinel,
 * after which nothing is read. push() may split the text anywhere.
 *
 *   const r = new IrReader((row) => ...);  r.push(text); ...; r.end();
 *   r.meta, r.rows, r.complete
 */
/** The longest unfinished record IrReader holds (O12: characters; see splitter MAX_ROW_BYTES) */
export const MAX_ROW_CHARS = 16 << 20;

export class IrReader {
  constructor(onRow, { maxRowChars = MAX_ROW_CHARS } = {}) {
    this.onRow = onRow;
    this.maxRowChars = maxRowChars;
    this.read = 0;             // characters consumed (the error's offset)
    this.meta = null;
    this.rows = 0;
    this.complete = false;
    this.endTag = null;        // the ~end row's f29: table tag, "off", or "" (IR 1/2: none)
    this.cols = null;          // header position of each of HEADER, or null (positional)
    this.first = true;
    this.buf = "";             // the unfinished record
  }

  push(text) {
    if (this.complete) return;
    const s = this.buf ? this.buf + text : text;
    const consumed = this._scan(s, false);
    this.buf = consumed < s.length ? s.slice(consumed) : "";
    this.read += consumed;
    if (this.buf.length > this.maxRowChars) {
      const e = new Error(`an IR record longer than ${this.maxRowChars >> 20} M characters starts at character ${this.read} (malformed IR: an unterminated quote?)`);
      e.name = "RowTooLong";
      e.offset = this.read;
      throw e;
    }
  }

  end() {
    if (!this.complete && this.buf) {
      const s = this.buf;
      this.buf = "";
      this._scan(s, true);
    }
  }

  // parses complete records of s; returns how many characters were consumed
  _scan(s, final) {
    const n = s.length;
    let i = 0;
    while (i < n && !this.complete) {
      const start = i;
      if (s.charCodeAt(i) === 35 && s.startsWith("#wp ", i)) {        // comment line
        let j = s.indexOf("\n", i);
        if (j < 0) { if (!final) return start; j = n; }
        if (this.meta === null) {
          const line = s.slice(i + 4, j).replace(/\r$/, "");
          try { this.meta = JSON.parse(line); } catch { this.meta = {}; }
        }
        i = j + 1;
        continue;
      }
      const row = [];
      let field = "";
      let done = false;
      while (i < n) {
        const c = s.charCodeAt(i);
        if (c === QUOTE) {                                      // quoted field
          let j = i + 1;
          let out = "";
          for (;;) {
            const q = s.indexOf('"', j);
            if (q < 0) { j = -1; break; }
            if (q + 1 < n && s.charCodeAt(q + 1) === QUOTE) { out += s.slice(j, q + 1); j = q + 2; continue; }
            if (q + 1 >= n && !final) { j = -1; break; }         // a "" may straddle chunks
            out += s.slice(j, q);
            j = q + 1;
            break;
          }
          if (j < 0) { if (!final) return start; out += s.slice(i + 1); i = n; field = out; break; }
          field = out;
          i = j;
          // text after the closing quote up to the delimiter belongs to the field (lenient)
          while (i < n) {
            const d = s.charCodeAt(i);
            if (d === COMMA || d === LF || d === CR) break;
            field += s[i]; i++;
          }
          continue;
        }
        if (c === COMMA) { row.push(field); field = ""; i++; continue; }
        if (c === LF || c === CR) {
          row.push(field); field = "";
          if (c === CR) {
            if (i + 1 >= n && !final) return start;            // CRLF may straddle chunks
            if (i + 1 < n && s.charCodeAt(i + 1) === LF) i++;
          }
          i++;
          done = true;
          break;
        }
        // unquoted run up to the next delimiter
        let j = i;
        while (j < n) {
          const d = s.charCodeAt(j);
          if (d === COMMA || d === LF || d === CR) break;
          j++;
        }
        field += s.slice(i, j);
        i = j;
      }
      if (!done) {
        if (!final) return start;
        row.push(field);
      }
      this._row(row);
    }
    return i;
  }

  _row(row) {
    if (row.length === 1 && row[0] === "") return;                 // blank line
    if (this.first) {
      this.first = false;
      if (row.includes("cat") && row.includes("f00")) {            // a header
        const pos = new Map(row.map((h, k) => [h, k]));
        this.cols = HEADER.map((h) => (pos.has(h) ? pos.get(h) : -1));
        return;
      }
    }
    let r;
    if (this.cols) {
      r = new Array(WIDTH);
      for (let k = 0; k < WIDTH; k++) { const p = this.cols[k]; r[k] = p >= 0 && p < row.length ? row[p] : ""; }
    } else {
      r = row.length >= WIDTH ? row.slice(0, WIDTH) : row.concat(new Array(WIDTH - row.length).fill(""));
    }
    if (r[0] === SENTINEL) {
      this.complete = true;
      this.endTag = IOC_SLOT === null ? "" : r[IOC_SLOT + 1] || "";
      return;
    }
    this.rows++;
    this.onRow(r);
  }
}

/** All rows of one IR text (tests, small files). */
export function parseIr(text) {
  const rows = [];
  const r = new IrReader((x) => rows.push(x));
  r.push(text);
  r.end();
  return { rows, meta: r.meta, complete: r.complete, endTag: r.endTag };
}

/** One CSV line as ir.format_row writes it (quoted only when it must be). */
export function formatRow(row) {
  return row.map((s) => (s && /[,"\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s)).join(",") + "\n";
}

// ----------------------------------------------------------------------- typed slots

const BOOLS = SCHEMA.bools;

function parseJson(s) {
  try { return { ok: true, v: JSON.parse(s) }; } catch { return { ok: false, v: s }; }
}

/** A typed cell decoded as ir._decode does (non-empty s). */
export function decodeCell(type, s) {
  // "lastseg" (IR 1: the last segment of a web resourceId) and its successor "rid" (the full
  // id, lower-cased): both plain text, the parser derives the last segment from either
  if (type === "lastseg" || type === "rid" || type === "present" || type === "path" || !type) return s;
  if (type === "bool") {
    const b = BOOLS[s.toLowerCase()];
    return b === undefined ? s : b;
  }
  if (type === "agwdata") return { data: s };
  const { ok, v } = parseJson(s);
  if (!ok) return s;
  if (type === "matches") return { matches: v };
  if (type === "headers") {
    if (!Array.isArray(v)) return v;
    const h = {};
    for (const pair of v) {
      if (Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string" &&
          !Object.prototype.hasOwnProperty.call(h, pair[0])) {
        Object.defineProperty(h, pair[0], { value: pair[1], enumerable: true, writable: true, configurable: true });
      }
    }
    return h;
  }
  return v;                                              // json, lasterror, targets
}

/**
 * The flat record a row stands for (ir.row_to_record): {category, field: value, ...} for a web
 * row, {category, top-level keys..., properties: {...}} for an extra-source row, the parser's
 * rejection stub for a ~drop row, null for unknown codes. Keys keep slot order.
 */
export function rowToRecord(row) {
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
      const v = slot.type ? decodeCell(slot.type, s) : s;
      const dst = slot.level === "p" ? props : rec;
      if (!Object.prototype.hasOwnProperty.call(dst, slot.name)) dst[slot.name] = v;
    }
    if (props) rec.properties = props;
    if (IOC_SLOT !== null) rec[CISA_KEY] = row[IOC_SLOT + 1] || "";
    return rec;
  }
  if (cat === DROP) {
    const stub = SCHEMA.drop.stubs[row[SCHEMA.drop.key_slot + 1] || ""];
    return stub ? { ...stub } : null;
  }
  return null;
}

// ----------------------------------------------------------------------------- time

const DIM = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor((y >= 0 ? y : y - 399) / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

const isDigit = (c) => c >= 48 && c <= 57;
function digits(s, a, b) {
  for (let i = a; i < b; i++) if (!isDigit(s.charCodeAt(i))) return false;
  return true;
}

function civil(y, mo, d, hh, mi, ss) {
  const leap = mo === 2 && (y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0)) ? 1 : 0;
  if (!(mo >= 1 && mo <= 12 && d >= 1 && d <= DIM[mo] + leap && hh < 24 && mi < 60 && ss < 60 && y >= 1)) return null;
  return daysFromCivil(y, mo, d) * 86400 + hh * 3600 + mi * 60 + ss;
}

/**
 * parser.parse_time: ISO-8601 with up to 7 fraction digits, Z or +hh:mm, naive = UTC ->
 * epoch seconds (the same float). The fast path is exact; the datetime.fromisoformat fallback
 * covers the common extended forms only (date, hh:mm, offsets with seconds) and returns null
 * for the rest. The engine may pass its full port (engine/pytime.js) instead.
 */
export function parseTime(s) {
  if (!s || typeof s !== "string") return null;
  const n = s.length;
  if (n < 19 || s[4] !== "-" || s[7] !== "-" || (s[10] !== "T" && s[10] !== " ") || s[13] !== ":" || s[16] !== ":") {
    return slowTime(s.trim());
  }
  if (!(digits(s, 0, 4) && digits(s, 5, 7) && digits(s, 8, 10) && digits(s, 11, 13) && digits(s, 14, 16) && digits(s, 17, 19))) {
    return slowTime(s.trim());
  }
  const epoch = civil(+s.slice(0, 4), +s.slice(5, 7), +s.slice(8, 10), +s.slice(11, 13), +s.slice(14, 16), +s.slice(17, 19));
  if (epoch === null) return slowTime(s.trim());
  if (n === 19) return epoch;
  let i = 19, micros = 0;
  if (s[19] === ".") {
    let j = 20;
    while (j < n && isDigit(s.charCodeAt(j))) j++;
    if (j === 20) return slowTime(s.trim());
    const frac = s.slice(20, Math.min(j, 26));
    micros = Number(frac) * 10 ** (6 - frac.length);
    i = j;
  }
  let offset;
  if (i === n) offset = 0;
  else if (s[i] === "Z" && i + 1 === n) offset = 0;
  else if (i + 6 === n && (s[i] === "+" || s[i] === "-") && s[i + 3] === ":" && digits(s, i + 1, i + 3) && digits(s, i + 4, i + 6)) {
    offset = Number(s.slice(i + 1, i + 3)) * 3600 + Number(s.slice(i + 4, i + 6)) * 60;
    if (offset >= 86400) return null;
    if (s[i] === "-") offset = -offset;
  } else return slowTime(s.trim());
  return ((epoch - offset) * 1000000 + micros) / 1000000;
}

const SLOW = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2})(?::(\d{2})(?::(\d{2})(?:[.,](\d{1,6}))?)?)?(?:(Z)|([+-])(\d{2}):?(\d{2})(?::?(\d{2}))?)?)?$/;

function slowTime(s) {
  // fractions cut to 6 digits first, as _slow_time does
  const k = s.indexOf(".", 19);
  if (k >= 0) {
    let j = k + 1;
    while (j < s.length && isDigit(s.charCodeAt(j))) j++;
    if (j - k - 1 > 6) s = s.slice(0, k + 7) + s.slice(j);
  }
  const m = SLOW.exec(s);
  if (!m) return null;
  const epoch = civil(+m[1], +m[2], +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0));
  if (epoch === null) return null;
  const micros = m[7] ? Number(m[7].padEnd(6, "0")) : 0;
  let offset = 0;
  if (m[9]) {
    offset = Number(m[10]) * 3600 + Number(m[11]) * 60 + Number(m[12] || 0);
    if (offset >= 86400) return null;
    if (m[9] === "-") offset = -offset;
  }
  return ((epoch - offset) * 1000000 + micros) / 1000000;
}

/** The record time a window applies to (ir.row_time); null when it does not parse. */
export function rowTime(row, parse = parseTime) {
  const cat = row[0];
  const t = SLOTS.get(cat);
  if (t && t.web) return row[1] ? parse(row[1]) : null;
  if (t || cat === DROP) {
    for (let k = 1; k <= N_TIME; k++) {
      if (row[k]) { const v = parse(row[k]); if (v !== null) return v; }
    }
  }
  return null;
}

/** [start, end) windows; a null time is inside (the parser counts it as bad_time). */
export function inWindows(t, windows) {
  if (!windows || !windows.length || t === null || t === undefined) return true;
  for (const [a, b] of windows) if (a <= t && t < b) return true;
  return false;
}

/**
 * Row filter for one input: the caller's windows and the window the file's metadata names (a
 * fetched slice, whose _time range was padded). Counts go to stats (ir_rows,
 * ir_outside_window, ir_unknown_rows), as read_ir counts them.
 */
export function makeRowFilter({ windows = null, meta = null, stats = null, parse = parseTime } = {}) {
  const own = meta && Array.isArray(meta.window) ? [meta.window] : null;
  const need = (windows && windows.length) || own;
  return (row) => {
    if (stats) stats.ir_rows = (stats.ir_rows || 0) + 1;
    if (need) {
      const t = rowTime(row, parse);
      if (!inWindows(t, windows) || !inWindows(t, own)) {
        if (stats) stats.ir_outside_window = (stats.ir_outside_window || 0) + 1;
        return false;
      }
    }
    return true;
  };
}

/** IR text(s) -> flat records, windows applied (ir.read_ir for in-memory text); `slices`: one
 * {category: SLICE_CATEGORY, webprintCisa: <~end f29>} record after each complete text. */
export function readIr(texts, { windows = null, stats = null, parse = parseTime, slices = false } = {}) {
  const out = [];
  for (const text of Array.isArray(texts) ? texts : [texts]) {
    let filter = null;
    const r = new IrReader((row) => {
      filter ??= makeRowFilter({ windows, meta: r.meta, stats, parse });
      if (!filter(row)) return;
      const rec = rowToRecord(row);
      if (rec === null) { if (stats) stats.ir_unknown_rows = (stats.ir_unknown_rows || 0) + 1; return; }
      out.push(rec);
    });
    r.push(text);
    r.end();
    if (slices && r.complete) out.push({ category: SLICE_CATEGORY, [CISA_KEY]: r.endTag || "" });
  }
  return out;
}
