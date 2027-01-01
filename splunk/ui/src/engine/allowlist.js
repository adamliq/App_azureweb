// webprint/allowlist.py in the browser (DESIGN.md section 29): the IP allow-list. Same names
// (camelCase), same results, same error codes and messages as Python, byte for byte
// (tests/fixtures/ir/vectors.json "allowlist").
//
// An allow-listed address is still analysed and shown: apply() marks its Threat IPs row and
// anomalies (`allowlist` keys) and ipstats.finish leaves the suppressed ones out of the verdict
// totals and the Threat IPs ranking. Scores and verdicts are never changed. An allow-listed
// address with a CISA indicator, threat intelligence or a full kill chain is a conflict, never
// hidden. With no list (or an empty one) apply() strips every mark: the report is
// byte-identical to one never allow-listed.
//
// Imported files are untrusted data: size, line and entry limits, a strict grammar, cleaned
// reasons, explicit own-property reads of parsed JSON (never a spread or Object.assign of it),
// forbidden keys refused, and formula-escaped CSV cells on export.

import CONFIG_TABLE from "./generated/config.json" with { type: "json" };
import { clean } from "./context.js";
import { parseOne } from "./target.js";
import { NetClassifier } from "./net.js";
import { cmpStr, cpLen } from "./pystr.js";
import { sha256Str } from "./hash.js";
import { finish } from "./ipstats.js";

export const ALLOWLIST_VERSION = 1;
export const MAX_BYTES = 1 << 20;
export const MAX_LINES = 20000;
export const MAX_LINE_BYTES = 1024;
export const MAX_ENTRIES = 10000;
export const REASON_MAX = 200;
const ITEM_ECHO = 64;
export const REPORT_MAX = 200;
export const CONFLICTS_MAX = 500;
const JSON_MAX_DEPTH = 3;
export const MIN_PREFIX = Object.freeze({ 4: 16, 6: 48 });
export const BROAD_PREFIX = Object.freeze({ 4: 24, 6: 64 });
export const FORMATS = Object.freeze(["csv", "txt", "json"]);
const IP_KEYS = ["ip", "cidr", "address", "net"];
const FIELD_KEYS = ["reason", "expires", "added"];
const JSON_TOP_KEYS = ["version", "entries", "generator", "digest"];
const FORBIDDEN_KEYS = ["__proto__", "constructor", "prototype"];

export const MESSAGES = Object.freeze({
  too_large: "the file is larger than 1 MiB",
  encoding: "not UTF-8 text: save the file as CSV UTF-8 or plain UTF-8 text",
  too_many_lines: "more than 20000 lines",
  line_too_long: "the line is longer than 1024 bytes",
  too_many: "more than 10000 entries",
  empty: "no address given",
  too_long: "longer than 49 characters",
  chars: "only hex digits, '.', ':' and one '/' are allowed (no ports, brackets or zones)",
  address: "not an IPv4 address (a.b.c.d, no leading zeros) or IPv6 address (no embedded dotted quad)",
  prefix: "the prefix must be /0-/32 (IPv4) or /0-/128 (IPv6), with one '/'",
  too_broad: "too broad: at least /16 (IPv4) or /48 (IPv6)",
  mapped: "an IPv4-mapped IPv6 address (::ffff:a.b.c.d): give the IPv4 address itself",
  host_bits: "host bits are set",
  expires: "expires must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC, year 2000-2999)",
  header: "no ip, cidr, address or net column in the CSV header",
  header_semicolon: "no ip, cidr, address or net column in the CSV header (the file must be comma-separated, not semicolons)",
  columns: "more cells than the header",
  quote: "unterminated or misplaced quote (a quoted cell must close on its own line)",
  token: "unexpected text: a line is ITEM [expires=DATE] [# reason]",
  json: "not valid JSON",
  json_depth: "JSON nested deeper than 3 levels",
  json_top: "the top level must be an object {\"version\": 1, \"entries\": [...]}",
  json_entries: "entries must be a list",
  version: "version must be 1",
  version_config: "no entries list: this looks like a webprint config file or report, not an allow-list",
  entry_type: "an entry must be an object",
  field_type: "a field must be a string or null",
  forbidden_key: "forbidden key (__proto__, constructor or prototype)",
  dup: "the same address or range appears earlier; the first one is kept",
  no_reason: "no reason given",
  reason_truncated: "the reason is longer than 200 characters and was shortened",
  broad: "a wide range: wider than /24 (IPv4) or /64 (IPv6)",
  unknown_column: "unknown column, ignored",
  unknown_key: "unknown key, ignored",
  digest_mismatch: "the digest does not match the entries: the file was edited after export",
  added_ignored: "added is not a valid date and was ignored",
  expired_now: "already expired at the run's window end",
});

const WS = " \t\n\r\f\v";
const WS_RUN = /[ \t\n\r\f\v]+/;
const TRIM = /^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g;
const DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2}):([0-9]{2})Z)?$/;
const FORMULA = "=+-@\t\r";
const NUMERIC = /^-?[0-9]+(\.[0-9]+)?([eE]-?[0-9]+)?$/;
const ZERO = Object.freeze({ 4: 0, 6: 0 });
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const trim = (s) => s.replace(TRIM, "");
const lower = (s) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
/** Python truthiness of a JSON value */
const truthy = (v) => !(v === null || v === undefined || v === false || v === 0 || v === "" ||
  (Array.isArray(v) && v.length === 0) || (isObj(v) && Object.keys(v).length === 0));

/** An allow-list that cannot be used; .errors as parseText reports them */
export class AllowlistError extends Error {
  constructor(errors) {
    super(errors.slice(0, 5).map((e) => `line ${e.line}: ${e.code}: ${e.message}`).join("; ") || "invalid allow-list");
    this.name = "AllowlistError";
    this.errors = errors;
    this.detail = { errors };
  }
}

// ------------------------------------------------------------------------------ small helpers

function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

const leap = (y) => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
const DIM = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** allowlist.expires_epoch: epoch seconds of an expiry (a date is its 23:59:59 UTC), or null */
export function expiresEpoch(text) {
  if (typeof text !== "string") return null;
  const m = DATE.exec(text);
  if (!m) return null;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  if (!(y >= 2000 && y <= 2999 && mo >= 1 && mo <= 12)) return null;
  const dim = mo === 2 && leap(y) ? 29 : DIM[mo - 1];
  if (!(d >= 1 && d <= dim)) return null;
  let hh = 23, mm = 59, ss = 59;
  if (m[4] !== undefined) {
    hh = Number(m[4]); mm = Number(m[5]); ss = Number(m[6]);
    if (hh > 23 || mm > 59 || ss > 59) return null;
  }
  return daysFromCivil(y, mo, d) * 86400 + hh * 3600 + mm * 60 + ss;
}

/** report.js csvCell (allowlist.csv_cell): quoted when needed and formula-escaped */
export function csvCell(v) {
  let s = v === null || v === undefined ? "" : String(v);
  const t = s.replace(/^'+/, "");
  if (t !== "" && FORMULA.includes(t[0]) && !NUMERIC.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** A single address without its /32 or /128 */
export function display(net) {
  if (net.includes(":")) return net.endsWith("/128") ? net.slice(0, -4) : net;
  return net.endsWith("/32") ? net.slice(0, -3) : net;
}

/** {v, n, p} of a canonical net or address text, or null (allowlist._key) */
export function keyOf(item) {
  if (typeof item !== "string" || item === "") return null;
  const r = parseOne(item, ZERO, true);
  return r.code ? null : { v: r.v, n: r.n, p: r.p };
}

const cmpN = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
export const cmpKey = (a, b) => (a.v - b.v) || cmpN(a.n, b.n) || (a.p - b.p);

/** allowlist.parse_item: {net, v, p, code} of one trimmed item (code null when valid) */
export function parseItem(item) {
  if (!item) return { net: null, v: null, p: null, code: "empty" };
  const r = parseOne(item, MIN_PREFIX);
  if (r.code) return { net: null, v: null, p: null, code: r.code };
  const host = parseOne(item.split("/")[0], ZERO);
  if (!host.code && host.n !== r.n) return { net: r.text, v: r.v, p: r.p, code: "host_bits" };
  return { net: r.text, v: r.v, p: r.p, code: null };
}

function utf8Len(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d < 0xe000) { n += 4; i++; } else n += 3;
    } else n += 3;
  }
  return n;
}

function hasLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xe000) {
      if (c < 0xdc00 && i + 1 < s.length) {
        const d = s.charCodeAt(i + 1);
        if (d >= 0xdc00 && d < 0xe000) { i++; continue; }
      }
      return true;
    }
  }
  return false;
}

// ------------------------------------------------------------------------------ parsing

class Out {
  constructor(fmt) {
    this.fmt = fmt;
    this.errors = [];
    this.warnings = [];
    this.errorsMore = 0;
    this.warningsMore = 0;
    this.entries = [];
    this.seen = new Set();
    this.lines = 0;
  }

  rec(line, item, code, message, where) {
    const e = { line, item: typeof item === "string" ? clean(item, ITEM_ECHO) || "" : "", code, message: message || MESSAGES[code] };
    if (where !== null && where !== undefined) e.where = where;
    return e;
  }

  error(line, item, code, message = null, where = null) {
    if (this.errors.length < REPORT_MAX) this.errors.push(this.rec(line, item, code, message, where));
    else this.errorsMore++;
  }

  warn(line, item, code, message = null, where = null) {
    if (this.warnings.length < REPORT_MAX) this.warnings.push(this.rec(line, item, code, message, where));
    else this.warningsMore++;
  }

  fatal(code, message = null) {
    this.entries = [];
    this.errors = [this.rec(0, "", code, message, null)];
    this.errorsMore = 0;
    return this;
  }

  entry(line, rawIp, reason, expires, added, where = null) {
    const item = typeof rawIp === "string" ? trim(rawIp) : "";
    const r = parseItem(item);
    if (r.code === "host_bits") { this.error(line, item, r.code, `host bits are set: did you mean ${r.net}?`, where); return; }
    if (r.code) { this.error(line, item, r.code, null, where); return; }
    let exp = null;
    if (typeof expires === "string" && trim(expires)) {
      exp = trim(expires);
      if (expiresEpoch(exp) === null) { this.error(line, exp, "expires", null, where); return; }
    }
    if (this.seen.has(r.net)) { this.warn(line, item, "dup", null, where); return; }
    const full = typeof reason === "string" ? clean(reason, 2 ** 30) : null;
    let rs;
    if (full === null) { rs = ""; this.warn(line, item, "no_reason", null, where); }
    else if (cpLen(full) > REASON_MAX) { rs = clean(reason, REASON_MAX); this.warn(line, item, "reason_truncated", null, where); }
    else rs = full;
    let ad = null;
    if (typeof added === "string" && trim(added)) {
      ad = trim(added);
      if (expiresEpoch(ad) === null) { this.warn(line, ad, "added_ignored", null, where); ad = null; }
    }
    if (r.p < BROAD_PREFIX[r.v]) this.warn(line, item, "broad", null, where);
    this.seen.add(r.net);
    this.entries.push({ net: r.net, reason: rs, expires: exp, added: ad });
  }

  result() {
    if (this.entries.length > MAX_ENTRIES) this.fatal("too_many");
    return { format: this.fmt, entries: canonical(this.entries), errors: this.errors, errors_more: this.errorsMore,
      warnings: this.warnings, warnings_more: this.warningsMore, lines: this.lines };
  }
}

function splitLines(text) {
  const lines = text.split("\n");
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines.map((x) => (x.endsWith("\r") ? x.slice(0, -1) : x));
}

/** The cells of one CSV record on one line, or null on a quote error (allowlist._csv_cells) */
function csvCells(line) {
  const cells = [];
  let i = 0;
  const n = line.length;
  for (;;) {
    while (i < n && (line[i] === " " || line[i] === "\t")) i++;
    let cell;
    if (i < n && line[i] === '"') {
      i++;
      let buf = "";
      for (;;) {
        if (i >= n) return null;
        const c = line[i];
        if (c === '"') {
          if (i + 1 < n && line[i + 1] === '"') { buf += '"'; i += 2; continue; }
          i++;
          break;
        }
        if (c === "\r" || c === "\n") return null;
        buf += c;
        i++;
      }
      while (i < n && (line[i] === " " || line[i] === "\t")) i++;
      cell = buf;
      if (i < n && line[i] !== ",") return null;
    } else {
      let j = line.indexOf(",", i);
      if (j < 0) j = n;
      cell = line.slice(i, j);
      if (cell.includes('"')) return null;
      i = j;
    }
    cell = trim(cell);
    if (cell[0] === "'") {
      const t = cell.replace(/^'+/, "");
      if (t !== "" && FORMULA.includes(t[0])) cell = cell.slice(1);
    }
    cells.push(cell);
    if (i >= n) return cells;
    i++;
  }
}

function headerIndex(cells) {
  const idx = new Map();
  const unknown = [];
  cells.forEach((c, i) => {
    const k = lower(c);
    if (IP_KEYS.includes(k) && !idx.has("ip")) idx.set("ip", i);
    else if (FIELD_KEYS.includes(k) && !idx.has(k)) idx.set(k, i);
    else unknown.push([i, c]);
  });
  return idx.has("ip") ? { idx, unknown } : { idx: null, unknown };
}

function isCsvHeader(line) {
  const cells = csvCells(line);
  return cells !== null && cells.some((c) => IP_KEYS.includes(lower(c)));
}

function firstContentLine(lines) {
  for (const x of lines) {
    const t = trim(x);
    if (t && !t.startsWith("#")) return x;
  }
  return null;
}

const tooLong = (line) => line.length > MAX_LINE_BYTES / 4 && utf8Len(line) > MAX_LINE_BYTES;

function parseTxt(lines, out) {
  lines.forEach((raw, i) => {
    const ln = i + 1;
    if (tooLong(raw)) { out.error(ln, "", "too_long", MESSAGES.line_too_long); return; }
    let line = trim(raw);
    if (!line || line.startsWith("#")) return;
    let reason = null;
    for (let k = 1; k < line.length; k++) {
      if (line[k] === "#" && WS.includes(line[k - 1])) {
        reason = line.slice(k + 1);
        line = trim(line.slice(0, k));
        break;
      }
    }
    const toks = line.split(WS_RUN).filter((t) => t !== "");
    const item = toks.length ? toks[0] : "";
    let expires = null, bad = null;
    for (const t of toks.slice(1)) {
      if (lower(t.slice(0, 8)) === "expires=" && expires === null) {
        expires = t.slice(8);
        if (!expires) { bad = t; break; }
      } else { bad = t; break; }
    }
    if (bad !== null) { out.error(ln, bad, "token"); return; }
    out.entry(ln, item, reason, expires, null);
  });
}

function parseCsv(lines, out) {
  let header = null;
  for (let i = 0; i < lines.length; i++) {
    const ln = i + 1, raw = lines[i];
    if (tooLong(raw)) { out.error(ln, "", "too_long", MESSAGES.line_too_long); continue; }
    const t = trim(raw);
    if (header === null) {
      if (!t || t.startsWith("#")) continue;
      const cells = csvCells(raw);
      const { idx, unknown } = headerIndex(cells || []);
      if (cells === null || idx === null) {
        out.fatal("header", MESSAGES[raw.includes(";") ? "header_semicolon" : "header"]);
        return;
      }
      for (const [, name] of unknown) out.warn(ln, name, "unknown_column");
      header = { idx, width: cells.length };
      continue;
    }
    if (!t) continue;
    const cells = csvCells(raw);
    if (cells === null) { out.error(ln, t, "quote"); continue; }
    const { idx, width } = header;
    if (cells.length > width) { out.error(ln, t, "columns"); continue; }
    while (cells.length < width) cells.push("");
    const get = (k) => (idx.has(k) ? cells[idx.get(k)] : null);
    out.entry(ln, get("ip"), get("reason"), get("expires"), get("added"));
  }
  if (header === null) out.fatal("header");
}

function jsonDepthOk(text) {
  let depth = 0, inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) {
      if (c === 0x5c) i++;                       // "\\": skip the escaped character
      else if (c === 0x22) inStr = false;
      continue;
    }
    if (c === 0x22) inStr = true;
    else if (c === 0x5b || c === 0x7b) { if (++depth > JSON_MAX_DEPTH) return false; }
    else if (c === 0x5d || c === 0x7d) depth--;
  }
  return true;
}

function parseJsonDoc(text, out) {
  if (!jsonDepthOk(text)) { out.fatal("json", MESSAGES.json_depth); return; }
  let doc;
  try { doc = JSON.parse(text); } catch { out.fatal("json"); return; }
  if (!isObj(doc)) { out.fatal("json", MESSAGES.json_top); return; }
  const keys = Object.keys(doc).sort(cmpStr);
  if (keys.some((k) => FORBIDDEN_KEYS.includes(k))) { out.fatal("forbidden_key"); return; }
  if (!own(doc, "entries")) { out.fatal("version", MESSAGES.version_config); return; }
  if (!(own(doc, "version") && doc.version === 1)) { out.fatal("version"); return; }
  const ents = doc.entries;
  if (!Array.isArray(ents)) { out.fatal("json", MESSAGES.json_entries); return; }
  if (ents.length > MAX_ENTRIES) { out.fatal("too_many"); return; }
  for (const k of keys) if (!JSON_TOP_KEYS.includes(k)) out.warn(0, k, "unknown_key");
  out.lines = ents.length;
  ents.forEach((e, i) => {
    const ln = i + 1, where = `entries[${i}]`;
    if (!isObj(e)) { out.error(ln, "", "entry_type", null, where); return; }
    const ekeys = Object.keys(e).sort(cmpStr);
    if (ekeys.some((k) => FORBIDDEN_KEYS.includes(k))) { out.error(ln, "", "forbidden_key", null, where); return; }
    if (ekeys.some((k) => !(e[k] === null || typeof e[k] === "string"))) { out.error(ln, "", "field_type", null, where); return; }
    const ipk = IP_KEYS.find((k) => own(e, k)) ?? null;
    for (const k of ekeys) if (!FIELD_KEYS.includes(k) && k !== ipk) out.warn(ln, k, "unknown_key", null, where);
    const get = (k) => (k !== null && own(e, k) ? e[k] : null);
    out.entry(ln, get(ipk), get("reason"), get("expires"), get("added"), where);
  });
  const dg = own(doc, "digest") ? doc.digest : null;
  if (typeof dg === "string" && dg !== (digest(out.entries) || "")) out.warn(0, "", "digest_mismatch");
}

/** allowlist.detect_format: csv, txt or json from the name's extension, else the content */
export function detectFormat(text, name = null) {
  const ext = typeof name === "string" && name.includes(".") ? lower(name.slice(name.lastIndexOf(".") + 1)) : "";
  if (ext === "csv" || ext === "json") return ext;
  if (ext !== "txt" && trim(text).startsWith("{")) return "json";
  const first = firstContentLine(splitLines(text));
  if (first !== null && isCsvHeader(first)) return "csv";
  return "txt";
}

/**
 * allowlist.parse_text: parse and validate an allow-list file (a Uint8Array / ArrayBuffer of
 * its bytes, or text). Returns {format, entries (canonical), errors, errors_more, warnings,
 * warnings_more, lines}; any error means the file must not be applied.
 */
export function parseText(data, fmt = null, name = null) {
  if (fmt !== null && !FORMATS.includes(fmt)) throw new Error(`format must be one of ${FORMATS.join(", ")}`);
  let text;
  if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
    const b = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    if (b.length > MAX_BYTES) return new Out(fmt || "txt").fatal("too_large").result();
    try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b); }
    catch { return new Out(fmt || "txt").fatal("encoding").result(); }
  } else if (typeof data === "string") {
    if (hasLoneSurrogate(data)) return new Out(fmt || "txt").fatal("encoding").result();
    if (utf8Len(data) > MAX_BYTES) return new Out(fmt || "txt").fatal("too_large").result();
    text = data;
  } else throw new TypeError("an allow-list is bytes or text");
  if (text.startsWith("\ufeff")) text = text.slice(1);
  const f = fmt || detectFormat(text, name);
  const out = new Out(f);
  if (f === "json") { parseJsonDoc(text, out); return out.result(); }
  const lines = splitLines(text);
  out.lines = lines.length;
  if (lines.length > MAX_LINES) return out.fatal("too_many_lines").result();
  if (f === "csv") parseCsv(lines, out);
  else parseTxt(lines, out);
  return out.result();
}

// ------------------------------------------------------------------------------ the list

function entryOf(e) {
  const g = (k) => (own(e, k) && e[k] !== undefined ? e[k] : null);
  return { net: e.net, reason: g("reason") || "", expires: g("expires"), added: g("added") };
}

/** allowlist.canonical: sorted by (version, address, prefix), one per net, fresh objects */
export function canonical(entries) {
  const seen = new Map();
  for (const e of entries || []) {
    if (!isObj(e) || !own(e, "net")) continue;
    const n = e.net;
    if (typeof n !== "string" || seen.has(n)) continue;
    const k = keyOf(n);
    if (k === null) continue;
    seen.set(n, { k, e: entryOf(e) });
  }
  return [...seen.values()].sort((a, b) => cmpKey(a.k, b.k)).map((x) => x.e);
}

/** allowlist.digest: sha256 of net, expires and reason of the canonical list, or null */
export function digest(entries) {
  const c = canonical(entries);
  if (!c.length) return null;
  return sha256Str(c.map((e) => `${e.net}\t${e.expires || ""}\t${e.reason}`).join("\n"));
}

/** allowlist.merge: {entries, diff: {added, changed, removed, unchanged}, errors} */
export function merge(current, incoming, mode = "merge") {
  if (mode !== "merge" && mode !== "replace") throw new Error("mode must be merge or replace");
  const curList = canonical(current);
  const cur = new Map(curList.map((e) => [e.net, e]));
  const inc = canonical(incoming);
  const out = mode === "replace" ? new Map() : new Map(cur);
  const diff = { added: [], changed: [], removed: [], unchanged: [] };
  for (const e of inc) {
    const old = cur.get(e.net);
    const nw = { net: e.net, reason: e.reason, expires: e.expires, added: e.added };
    if (old !== undefined && nw.added === null) nw.added = old.added;
    if (old === undefined) diff.added.push(nw);
    else if (old.reason !== nw.reason || old.expires !== nw.expires) {
      diff.changed.push({ net: e.net, before: { reason: old.reason, expires: old.expires },
        after: { reason: nw.reason, expires: nw.expires } });
    } else diff.unchanged.push(nw);
    out.set(e.net, nw);
  }
  if (mode === "replace") {
    const nets = new Set(inc.map((e) => e.net));
    diff.removed = curList.filter((e) => !nets.has(e.net));
  }
  const entries = canonical(out.values());
  if (entries.length > MAX_ENTRIES) {
    return { entries: curList, diff, errors: [{ line: 0, item: "", code: "too_many", message: MESSAGES.too_many }] };
  }
  return { entries, diff, errors: [] };
}

/** The JSON export's generator text, as Python's (webprint __version__) */
export const GENERATOR = `webprint ${CONFIG_TABLE.webprint}`;

/** allowlist.export: the canonical file text, csv (CRLF, formula-escaped), txt (LF) or json */
export function exportText(entries, fmt, generator = null) {
  const c = canonical(entries);
  if (fmt === "csv") {
    const lines = ["ip,reason,expires"];
    for (const e of c) lines.push([display(e.net), e.reason, e.expires || ""].map(csvCell).join(","));
    return lines.join("\r\n") + "\r\n";
  }
  if (fmt === "txt") {
    const d = digest(c);
    const out = [`# webprint IP allow-list v1 \u2014 ${c.length} entries` + (d ? ` \u2014 sha256 ${d}` : "")];
    for (const e of c) {
      let line = display(e.net);
      if (e.expires) line += `  expires=${e.expires}`;
      if (e.reason) line += `  # ${e.reason}`;
      out.push(line);
    }
    return out.join("\n") + "\n";
  }
  if (fmt === "json") {
    // keys in sorted order: JSON.stringify(x, null, 1) then equals json.dumps(indent=1, sort_keys=True)
    const doc = { digest: digest(c), entries: c.map((e) => ({ added: e.added, expires: e.expires, ip: display(e.net), reason: e.reason })),
      generator: generator !== null ? generator : GENERATOR, version: ALLOWLIST_VERSION };
    return JSON.stringify(doc, null, 1) + "\n";
  }
  throw new Error(`format must be one of ${FORMATS.join(", ")}`);
}

// ------------------------------------------------------------------------------ the report

/** Longest-prefix match over a list of entries: one table per prefix length */
export class Matcher {
  constructor(entries) {
    const tabs = { 4: new Map(), 6: new Map() };
    for (const e of entries) {
      const k = keyOf(e.net);
      if (k === null) continue;
      let t = tabs[k.v].get(k.p);
      if (!t) tabs[k.v].set(k.p, t = new Map());
      if (!t.has(k.n)) t.set(k.n, e);
    }
    this.tables = {};
    for (const v of [4, 6]) {
      this.tables[v] = [...tabs[v].entries()].sort((a, b) => b[0] - a[0]).map(([p, t]) => {
        if (v === 4) return [p, p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0, t];
        return [p, ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - p)) - 1n), t];
      });
    }
  }

  /** The most specific entry containing an address (or, with a CIDR, the whole net) */
  find(text, maxPrefix = null) {
    if (typeof text !== "string") return null;
    const k = keyOf(text);
    if (k === null) return null;
    if (maxPrefix === null && text.includes("/")) maxPrefix = k.p;
    for (const [plen, mask, t] of this.tables[k.v]) {
      if (maxPrefix !== null && plen > maxPrefix) continue;
      const e = t.get(k.v === 4 ? (k.n & mask) >>> 0 : k.n & mask);
      if (e !== undefined) return e;
    }
    return null;
  }
}

const addrOf = (entity) => entity.slice(3).split("|", 1)[0];

/** The address (ip anomalies) or net text (net anomalies) an anomaly is matched on */
function markKey(a) {
  const ent = a.entity;
  if (typeof ent !== "string") return null;
  if (a.kind === "ip" && ent.startsWith("ip:")) return addrOf(ent);
  if (a.kind === "net" && ent.startsWith("net:") && ent.includes("/")) return ent.slice(4);
  return null;
}

/** allowlist._artex_items: the report.artex entries that carry addresses (design 0.1.7 7.3) */
function artexItems(report) {
  const a = report.artex;
  if (!isObj(a)) return [];
  const names = isObj(a.names) ? a.names : {};
  const out = [];
  for (const lst of [a.workers, names.tokens, names.benign, a.generic]) {
    if (Array.isArray(lst)) for (const d of lst) if (isObj(d)) out.push(d);
  }
  return out;
}

/** allowlist._artex_rollups: the ips.rows[].artex and campaigns[].artex roll-ups */
function artexRollups(report) {
  const out = [];
  const rows = isObj(report.ips) && Array.isArray(report.ips.rows) ? report.ips.rows : [];
  for (const r of rows) if (isObj(r) && isObj(r.artex)) out.push(r.artex);
  for (const c of report.campaigns || []) if (isObj(c) && isObj(c.artex)) out.push(c.artex);
  return out;
}

/** allowlist._artex_allow: a worker, token or prefix seen only from allow-listed addresses is
 * marked allowlisted (R26), and so are the roll-ups of an allow-listed address and of a campaign
 * whose addresses are all allow-listed; the UI moves them to "authorised testing" */
function artexAllow(report, m) {
  for (const d of artexItems(report)) {
    const ips = (d.ips || []).filter((ip) => typeof ip === "string" && ip);
    if (ips.length && ips.every((ip) => m.find(ip) !== null)) d.allowlisted = true;
  }
  const rows = isObj(report.ips) && Array.isArray(report.ips.rows) ? report.ips.rows : [];
  for (const r of rows) {
    if (isObj(r) && isObj(r.artex) && typeof r.ip === "string" && m.find(r.ip) !== null) r.artex.allowlisted = true;
  }
  for (const c of report.campaigns || []) {
    if (!isObj(c) || !isObj(c.artex)) continue;
    const ips = (c.ips || []).filter((ip) => typeof ip === "string" && ip);
    if (ips.length && ips.every((ip) => m.find(ip) !== null)) c.artex.allowlisted = true;
  }
}

const hasTi = (m) => isObj(m) && Array.isArray(m.conflict) && m.conflict.includes("threat_intel");

function strip(report) {
  const ti = new Set();
  const ips = isObj(report.ips) ? report.ips : null;
  for (const r of (ips && ips.rows) || []) {
    if (own(r, "allowlist")) { if (hasTi(r.allowlist)) ti.add(r.ip); delete r.allowlist; }
  }
  for (const a of report.anomalies || []) {
    if (own(a, "allowlist")) { if (hasTi(a.allowlist)) ti.add(markKey(a)); delete a.allowlist; }
  }
  for (const c of report.campaigns || []) if (own(c, "allowlist")) delete c.allowlist;
  if (ips && isObj(ips.totals) && own(ips.totals, "allowlisted")) delete ips.totals.allowlisted;
  for (const d of [...artexItems(report), ...artexRollups(report)]) if (own(d, "allowlisted")) delete d.allowlisted;
  if (own(report, "allowlist")) delete report.allowlist;
  ti.delete(null);
  ti.delete(undefined);
  return ti;
}

/** allowlist.threat_list_digest */
export function threatListDigest(threatIps) {
  const items = [...new Set([...threatIps].map((x) => trim(String(x))).filter((x) => x))].sort(cmpStr);
  return sha256Str(items.join("\n"));
}

/**
 * allowlist.apply: mark the report's Threat IPs rows, ip and net anomalies and campaigns with the
 * active entries (in place) and finalize. An empty or missing list strips every mark. threatIps:
 * the run's effective threat list (its addresses are conflicts); null keeps the threat_intel
 * conflicts of earlier marks.
 */
export function apply(report, entries, threatIps = null) {
  const old = report.allowlist;
  const oldTld = isObj(old) && own(old, "ti_list_digest") ? old.ti_list_digest : null;
  const prevTi = strip(report);
  const ents = canonical(entries || []);
  if (!ents.length) { finish(report); return report; }
  const win = report.window;
  const wendText = isObj(win) && own(win, "end") ? win.end : null;
  const wend = expiresEpoch(wendText);
  const active = [], expired = [];
  for (const e of ents) {
    (e.expires !== null && wend !== null && expiresEpoch(e.expires) < wend ? expired : active).push(e);
  }
  const mAct = new Matcher(active), mExp = new Matcher(expired);
  const rows = (isObj(report.ips) && report.ips.rows) || [];
  const expHit = new Set();
  for (const r of rows) {
    const e = mAct.find(r.ip);
    if (e !== null) r.allowlist = { net: e.net, conflict: [] };
    else if (mExp.find(r.ip) !== null) expHit.add(r.ip);
  }
  artexAllow(report, mAct);
  for (const a of report.anomalies || []) {
    const k = markKey(a);
    if (k === null) continue;
    const e = mAct.find(k);
    if (e !== null) a.allowlist = { net: e.net, conflict: [] };
    else if (a.kind === "ip" && mExp.find(k) !== null) expHit.add(k);
  }
  report.allowlist = {
    version: ALLOWLIST_VERSION, digest: digest(ents), entries: ents.length, active: active.length,
    expired: expired.length, evaluated_at: wend !== null ? wendText : null, expired_hits: expHit.size,
    hits: active.map((e) => ({ net: e.net, reason: e.reason, expires: e.expires, ips: 0, anomalies: 0 })),
    ti_list_digest: threatIps !== null && threatIps !== undefined ? threatListDigest(threatIps) : oldTld,
  };
  return finalize(report, threatIps, prevTi);
}

// The threat-intelligence evidence of an address (shared with the High-fidelity families,
// hifi.js, so the two features never disagree on what counts as threat intelligence): reason
// code -> the allow-list conflict it raises.
export const INTEL_CONFLICT = { splunk_ip_intel: "splunk_ti", splunk_threat_activity: "splunk_ti",
  splunk_context: "splunk_ti", threat_list: "threat_intel", threat_intel_ip: "threat_intel",
  threat_list_prev: "threat_intel" };
export const INTEL_ORDER = ["threat_list", "threat_intel_ip", "threat_list_prev", "splunk_ip_intel",
  "splunk_threat_activity", "splunk_context"];

/** allowlist.intel_reasons: the threat-intelligence reason codes of an address, in INTEL_ORDER */
export function intelReasons(addr, row, anoms, ctxIps, tiCls, prevTi = null) {
  const got = new Set();
  if (isObj(row)) {
    const c = row.ctx;
    if (isObj(c)) {
      if (isObj(c.ti) && c.ti.hit === true) got.add("splunk_ip_intel");
      if (typeof c.tm === "number" && c.tm > 0) got.add("splunk_threat_activity");
    }
  }
  const x = typeof addr === "string" && isObj(ctxIps) && own(ctxIps, addr) ? ctxIps[addr] : null;
  if (isObj(x) && (truthy(x.ti) || truthy(x.activity))) got.add("splunk_context");
  if (tiCls !== null && tiCls !== undefined && typeof addr === "string" && tiCls.contains(addr)) got.add("threat_list");
  if (prevTi !== null && prevTi !== undefined && prevTi.has(addr)) got.add("threat_list_prev");
  for (const a of anoms || []) {
    if ((a.signals || []).some((sg) => isObj(sg) && sg.kind === "threat_intel_ip")) got.add("threat_intel_ip");
  }
  return INTEL_ORDER.filter((k) => got.has(k));
}

/**
 * allowlist.finalize: recompute conflicts, suppression, the campaigns' marks, report.allowlist's
 * counts and ipstats.finish from the marks already on the report (after a context attach).
 */
export function finalize(report, threatIps = null, prevTi = null) {
  const al = report.allowlist;
  if (!isObj(al)) return report;
  if (threatIps === undefined) threatIps = null;
  const ips = isObj(report.ips) ? report.ips : {};
  const rows = ips.rows || [];
  const anoms = report.anomalies || [];
  if (prevTi === null) {
    prevTi = new Set();
    for (const r of rows) if (hasTi(r.allowlist)) prevTi.add(r.ip);
    for (const a of anoms) if (hasTi(a.allowlist)) prevTi.add(markKey(a));
  }
  if (threatIps !== null) al.ti_list_digest = threatListDigest(threatIps);
  let tiCls = null;
  try { tiCls = threatIps && threatIps.length ? new NetClassifier([...threatIps]) : null; } catch { tiCls = null; }
  const ctx = report.context;
  const ctxIps = isObj(ctx) && isObj(ctx.ips) ? ctx.ips : {};
  const byIp = new Map();
  for (const a of anoms) {
    if (a.kind === "ip" && typeof a.entity === "string" && a.entity.startsWith("ip:")) {
      const k = addrOf(a.entity);
      if (!byIp.has(k)) byIp.set(k, []);
      byIp.get(k).push(a);
    }
  }
  const rowOf = new Map(rows.map((r) => [r.ip, r]));

  const ownWhy = (a, key) => {
    const w = new Set();
    if (truthy(a.cisa)) w.add("cisa");
    if ((a.signals || []).some((s) => isObj(s) && s.kind === "threat_intel_ip")) w.add("threat_intel");
    if (threatIps === null && prevTi.has(key)) w.add("threat_intel");
    return w;
  };
  const why = (addr) => {
    const w = new Set();
    const r = rowOf.get(addr);
    if (r !== undefined) {
      if (r.cisa !== null && r.cisa !== undefined) w.add("cisa");
      if (r.full_chain === true) w.add("kill_chain");
    }
    for (const k of intelReasons(addr, r, byIp.get(addr) || [], ctxIps, tiCls, threatIps === null ? prevTi : null)) {
      w.add(INTEL_CONFLICT[k]);
    }
    for (const a of byIp.get(addr) || []) if (truthy(a.cisa)) w.add("cisa");
    return w;
  };
  const memo = new Map();
  const whyM = (addr) => { if (!memo.has(addr)) memo.set(addr, why(addr)); return memo.get(addr); };
  const sortedOf = (set) => [...set].sort(cmpStr);

  for (const r of rows) if (isObj(r.allowlist)) r.allowlist.conflict = sortedOf(whyM(r.ip));
  const marked = rows.filter((r) => isObj(r.allowlist));
  const rowKeys = marked.map((r) => [keyOf(r.ip), r]);
  for (const a of anoms) {
    const m = a.allowlist;
    if (!isObj(m)) continue;
    const k = markKey(a);
    let w;
    if (a.kind === "ip") w = new Set(whyM(k));
    else {
      w = ownWhy(a, k);
      const nk = keyOf(k);
      if (nk !== null) {
        const sh = BigInt((nk.v === 4 ? 32 : 128) - nk.p);
        const nn = BigInt(nk.n) >> sh;
        for (const [rk, r] of rowKeys) {
          if (rk !== null && rk.v === nk.v && (BigInt(rk.n) >> sh) === nn) for (const x of whyM(r.ip)) w.add(x);
        }
      }
    }
    m.conflict = sortedOf(w);
  }
  const hits = (al.hits || []).filter(isObj);
  const hitOf = new Map(hits.map((h) => [h.net, h]));
  for (const h of hits) { h.ips = 0; h.anomalies = 0; }
  let supRows = 0, supAn = 0, nAn = 0;
  const conf = new Map();
  for (const r of marked) {
    const m = r.allowlist;
    const h = hitOf.get(m.net);
    if (h !== undefined) h.ips++;
    if (m.conflict.length) conf.set(r.ip, [m.net, m.conflict]);
    else if ((r.anomalies || 0) > 0) supRows++;
  }
  for (const a of anoms) {
    const m = a.allowlist;
    if (!isObj(m)) continue;
    nAn++;
    const h = hitOf.get(m.net);
    if (h !== undefined) h.anomalies++;
    if (!m.conflict.length) supAn++;
    else if (a.kind === "ip") {
      const addr = markKey(a);
      if (!conf.has(addr)) conf.set(addr, [m.net, m.conflict]);
    }
  }
  let nCamp = 0;
  const campRows = new Map();
  for (const r of marked) {
    for (const cid of r.campaigns || []) {
      if (!campRows.has(cid)) campRows.set(cid, []);
      campRows.get(cid).push(r);
    }
  }
  for (const c of report.campaigns || []) {
    const members = campRows.get(c.id);
    if (members && members.length) {
      nCamp++;
      c.allowlist = { ips: members.length, conflict: members.some((r) => r.allowlist.conflict.length > 0) };
    }
  }
  const order = [...conf.keys()].map((k) => [keyOf(k), k]).filter(([kk]) => kk !== null)
    .sort((a, b) => cmpKey(a[0], b[0])).map(([, k]) => k);
  const reasonOf = new Map(hits.map((h) => [h.net, own(h, "reason") ? h.reason : ""]));
  const conflicts = order.map((k) => ({ ip: k, net: conf.get(k)[0], reason: reasonOf.has(conf.get(k)[0]) ? reasonOf.get(conf.get(k)[0]) : "",
    why: [...conf.get(k)[1]] }));
  al.matched = { ips: marked.length, anomalies: nAn, campaigns: nCamp };
  al.suppressed = { ips: supRows, anomalies: supAn };
  al.hits = hits.filter((h) => h.ips || h.anomalies);
  al.conflicts = conflicts.slice(0, CONFLICTS_MAX);
  al.conflicts_more = Math.max(0, conflicts.length - CONFLICTS_MAX);
  finish(report);
  return report;
}

/** A Threat IPs row hidden by the allow-list: marked, with anomalies, no conflict */
export function suppressedRow(row) {
  const m = row && row.allowlist;
  return isObj(m) && !(Array.isArray(m.conflict) && m.conflict.length) && (row.anomalies || 0) > 0;
}

/** An anomaly hidden by the allow-list: marked, no conflict */
export function suppressedAnomaly(a) {
  const m = a && a.allowlist;
  return isObj(m) && !(Array.isArray(m.conflict) && m.conflict.length);
}

/**
 * The merged entries of several parsed files ({name, data} or text), in order, as
 * allowlist.load: throws AllowlistError on any error.
 */
export function loadAll(files, fmt = null) {
  let entries = [];
  const bad = [];
  const warnings = [];
  for (const f of files) {
    const res = parseText(f.data, fmt, f.name || null);
    bad.push(...res.errors);
    warnings.push(...res.warnings);
    if (!res.errors.length) {
      const m = merge(entries, res.entries, "merge");
      if (m.errors.length) bad.push(...m.errors);
      else entries = m.entries;
    }
  }
  if (bad.length) throw new AllowlistError(bad);
  return { entries, warnings };
}
