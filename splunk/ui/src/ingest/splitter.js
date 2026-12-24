// Row splitter for IR byte streams (splunk/DESIGN.md section 7.2). It only finds row ends: a byte
// loop that tracks quote parity, so decoding and CSV parsing can run in the pool. Every chunk it
// emits is a self-contained IR text: the stream's `#wp` metadata line (or the one the caller
// supplies) and its header row are carried in front of the rows, so ir.js reads each chunk alone.
//
//   const sp = new RowSplitter({ chunkBytes, meta });
//   for (const c of sp.push(bytes)) ...;  for (const c of sp.end()) ...;
//   sp.rows, sp.complete (the ~end sentinel was the last row), sp.bytes, sp.endTag (its f29)
//
// splitRows(stream, opts) is the async-generator form over a ReadableStream<Uint8Array>; it pulls
// only when the consumer asks for the next chunk, which is the backpressure section 7.2 wants.
import { SENTINEL, IOC_SLOT } from "../engine/ir.js";

const QUOTE = 34, LF = 10, CR = 13, HASH = 35, COMMA = 44;
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });
const SENT = enc.encode(SENTINEL);
export const CHUNK_BYTES = 4 << 20;
/**
 * The longest row (O12, splunk/PERFORMANCE.md "Memory guard"): IR rows are a few KB; a longer one
 * is malformed input (an unterminated quote makes the rest of the stream one row), which would
 * otherwise be held whole in memory. The slice fails with RowTooLong, which is not retried.
 */
export const MAX_ROW_BYTES = 16 << 20;

export class RowTooLong extends Error {
  constructor(tag, offset, max = MAX_ROW_BYTES) {
    super(`${tag ? `slice ${tag}: ` : ""}a row longer than ${max >> 20} MiB starts at byte ${offset} (malformed IR: an unterminated quote?)`);
    this.name = "RowTooLong";
    this.offset = offset;
  }
}

function concat(parts, n) {
  if (parts.length === 1 && parts[0].length === n) return parts[0];
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// the first field of a row (bytes), unquoted, or null when it is longer than the sentinel
function firstField(b, a, z) {
  let i = a;
  if (i < z && b[i] === QUOTE) {
    i++;
    const s = i;
    while (i < z && b[i] !== QUOTE) i++;
    return i - s <= 8 ? b.subarray(s, i) : null;
  }
  const s = i;
  while (i < z && b[i] !== COMMA && b[i] !== LF && b[i] !== CR) i++;
  return i - s <= 8 ? b.subarray(s, i) : null;
}

function isSentinel(f) {
  if (!f || f.length !== SENT.length) return false;
  for (let k = 0; k < f.length; k++) if (f[k] !== SENT[k]) return false;
  return true;
}

export class RowSplitter {
  /**
   * @param {{chunkBytes?: number, meta?: object|null, tag?: any}} opts  meta: written as the
   *   `#wp` line of every chunk (replacing the stream's own); otherwise the stream's is carried.
   */
  constructor({ chunkBytes = CHUNK_BYTES, meta = null, tag = null, maxRowBytes = MAX_ROW_BYTES } = {}) {
    this.chunkBytes = Math.max(1024, chunkBytes | 0);
    this.maxRowBytes = maxRowBytes;
    this.metaLine = meta ? enc.encode("#wp " + JSON.stringify(meta) + "\n") : null;
    this.ownMeta = !!meta;
    this.tag = tag;
    this.header = null;          // the header row's bytes, with its line end
    this.headerDone = false;
    this.catFirst = true;        // the header (if any) puts cat first; else the sentinel test
    this.inQuote = false;        //   reads the cat column
    this.catCol = 0;
    this.out = new Uint8Array(Math.min(this.chunkBytes + (64 << 10), 1 << 16));   // pending rows
    this.partBytes = 0;
    this._partRows = 0;
    this.carry = [];             // the unfinished row
    this.carryBytes = 0;
    this.lastRow = null;         // bytes of the last complete row (sentinel test)
    this.rows = 0;               // data rows (not header, comments, sentinel)
    this.bytes = 0;              // input bytes
    this.complete = false;
    this.endTag = "";            // the ~end row's f29 (table tag, "off"; "" for IR 1/2 or none)
    this.iocCol = IOC_SLOT === null ? -1 : IOC_SLOT + 1;   // f29's column (the header says)
    this.afterEnd = 0;           // rows seen after the sentinel (ignored)
    this.chunks = 0;
    this.rowStart = true;
  }

  _prefix() {
    const p = [];
    if (this.metaLine) p.push(this.metaLine);
    if (this.header) p.push(this.header);
    return p;
  }

  _append(row) {
    const need = this.partBytes + row.length;
    if (need > this.out.length) {
      let cap = this.out.length * 2;
      while (cap < need) cap *= 2;
      const b = new Uint8Array(cap);
      b.set(this.out.subarray(0, this.partBytes));
      this.out = b;
    }
    this.out.set(row, this.partBytes);
    this.partBytes = need;
  }

  _emit(out, final) {
    if (!this.partBytes) return;
    const pre = this._prefix();
    let n = this.partBytes;
    for (const p of pre) n += p.length;
    const bytes = new Uint8Array(n);
    let o = 0;
    for (const p of pre) { bytes.set(p, o); o += p.length; }
    bytes.set(this.out.subarray(0, this.partBytes), o);
    out.push({ bytes, rows: this._partRows, index: this.chunks++, final, tag: this.tag });
    this.partBytes = 0;
    this._partRows = 0;
  }

  // a complete row (with its line end) has been found: bytes b[a..z)
  _row(row) {
    // comments and blank lines
    if (row.length && row[0] === HASH && row.length >= 4 && row[1] === 0x77 && row[2] === 0x70 && row[3] === 0x20) {
      if (!this.metaLine && !this.headerDone) this.metaLine = row.slice();
      return null;
    }
    if (row.length === 0 || row[0] === LF || (row[0] === CR && (row.length === 1 || row[1] === LF))) return null;
    if (!this.headerDone) {
      this.headerDone = true;
      const text = dec.decode(row).replace(/\r?\n$/, "");
      const cols = text.split(",").map((s) => s.replace(/^"|"$/g, ""));
      if (cols.includes("cat") && cols.includes("f00")) {
        this.header = row.slice();
        this.catCol = cols.indexOf("cat");
        this.iocCol = IOC_SLOT === null ? -1 : cols.indexOf("f" + String(IOC_SLOT).padStart(2, "0"));
        return null;
      }
    }
    if (this.complete) { this.afterEnd++; return null; }
    let f;
    if (this.catCol === 0) f = firstField(row, 0, row.length);
    else {
      // rare: cat is not the first column; split this row (sentinel rows are short)
      const cells = dec.decode(row).replace(/\r?\n$/, "").split(",");
      const c = (cells[this.catCol] || "").replace(/^"|"$/g, "");
      f = enc.encode(c);
    }
    if (isSentinel(f)) {
      this.complete = true;
      // the sentinel's cells are plain (no commas, no quotes inside): its f29 is the CISA tag
      if (this.iocCol >= 0) {
        const cells = dec.decode(row).replace(/\r?\n$/, "").split(",");
        this.endTag = (cells[this.iocCol] || "").replace(/^"|"$/g, "");
      }
      return null;
    }
    this.rows++;
    this._partRows = (this._partRows || 0) + 1;
    return row;
  }

  /** Feed bytes; returns the chunks that became full. */
  push(u8) {
    const out = [];
    if (!u8 || !u8.length) return out;
    this.bytes += u8.length;
    let q = this.inQuote;
    let start = 0;
    const n = u8.length;
    for (let i = 0; i < n; i++) {
      const c = u8[i];
      if (c === QUOTE) { q = !q; continue; }
      if (c !== LF || q) continue;
      // a row ends at i (inclusive)
      let row;
      if (this.carryBytes) {
        this.carry.push(u8.subarray(start, i + 1));
        row = concat(this.carry, this.carryBytes + (i + 1 - start));
        this.carry = []; this.carryBytes = 0;
      } else {
        row = u8.subarray(start, i + 1);
      }
      start = i + 1;
      const kept = this._row(row);
      if (kept) {
        this._append(kept);
        if (this.partBytes >= this.chunkBytes) this._emit(out, false);
      }
    }
    this.inQuote = q;
    if (start < n) {
      if (this.carryBytes + (n - start) > this.maxRowBytes) throw new RowTooLong(this.tag, this.bytes - n + start - this.carryBytes, this.maxRowBytes);
      this.carry.push(u8.slice(start));   // copy: the caller may reuse its buffer
      this.carryBytes += n - start;
    }
    return out;
  }

  /** End of stream: the last row (no line end) and the last chunk. */
  end() {
    const out = [];
    if (this.carryBytes) {
      const row = concat(this.carry, this.carryBytes);
      this.carry = []; this.carryBytes = 0;
      const kept = this._row(row);
      if (kept) {
        this._append(kept);
        if (kept[kept.length - 1] !== LF) this._append(new Uint8Array([LF]));
      }
    }
    this._emit(out, true);
    if (out.length) out[out.length - 1].final = true;
    return out;
  }
}

/**
 * Async generator over a byte stream: yields {bytes, rows, index, final, tag} chunks of complete
 * rows, and returns {rows, bytes, complete, chunks}. Reads only when the consumer pulls.
 */
export async function* splitRows(stream, opts = {}) {
  const sp = new RowSplitter(opts);
  const reader = stream.getReader();
  try {
    for (;;) {
      if (opts.signal?.aborted) throw opts.signal.reason ?? new DOMException("aborted", "AbortError");
      const { value, done } = await reader.read();
      if (done) break;
      for (const c of sp.push(value)) yield c;
    }
    for (const c of sp.end()) yield c;
  } finally {
    try { reader.releaseLock(); } catch { /* still reading */ }
  }
  return { rows: sp.rows, bytes: sp.bytes, complete: sp.complete, chunks: sp.chunks, afterEnd: sp.afterEnd, endTag: sp.endTag };
}

/** True when the text's last row is the sentinel (ir.py _has_sentinel). */
export function hasSentinel(text) {
  const tail = text.replace(/[\r\n]+$/, "");
  const last = tail.slice(tail.lastIndexOf("\n") + 1);
  return last.split(",", 1)[0].replace(/^"|"$/g, "") === SENTINEL;
}
