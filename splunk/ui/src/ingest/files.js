// FileSource (splunk/DESIGN.md section 7.1): files the user drops or picks. IR files
// (`.wpir.csv`, optionally gzip, one or several gzip members) become slices; the other kinds
// are classified and handed to the engine's importers (raw Event Hub bodies or records → the
// parser port, a Python state tar → vdb, a Python report → the report view), which are not part
// of the ingest layer.
import { maybeGunzip } from "./gunzip.js";
import { IR_VERSION, IR_MIN, EXTRA_SOURCES, SENTINEL } from "../engine/ir.js";
import { splitCsv } from "./spl.js";
import { fnv1a } from "./plan.js";

const PEEK = 64 << 10;
const dec = new TextDecoder("utf-8", { fatal: false });
const EXTRA = new Set(EXTRA_SOURCES);

async function peek(stream, n = PEEK) {
  const r = stream.getReader();
  const parts = [];
  let got = 0;
  while (got < n) {
    const { value, done } = await r.read();
    if (done) break;
    parts.push(value); got += value.length;
  }
  r.cancel().catch(() => {});
  const out = new Uint8Array(Math.min(got, n));
  let o = 0;
  for (const p of parts) {
    const k = Math.min(p.length, out.length - o);
    out.set(p.subarray(0, k), o); o += k;
    if (o >= out.length) break;
  }
  return out;
}

/** What a file is, from its name and first bytes (decompressed). */
export function classify(name, head) {
  const n = String(name || "").toLowerCase();
  const text = typeof head === "string" ? head : dec.decode(head || new Uint8Array(0));
  if (/\.(tar|tar\.gz|tgz)$/.test(n)) return "state";
  if (text.length >= 262 && text.slice(257, 262) === "ustar") return "state";
  const t = text.replace(/^\uFEFF/, "").trimStart();
  const first = (splitCsv(t.split("\n", 1)[0] + "\n")[0] || []).map((c) => c.trim());
  if (/\.wpir\.csv(\.gz)?$/.test(n) || t.startsWith("#wp ") || (first.includes("cat") && first.includes("f00"))) {
    return "ir";
  }
  if (t.startsWith("{") || t.startsWith("[")) {
    if (/"anomalies"\s*:/.test(t) && /"sessions"\s*:/.test(t) && !/"records"\s*:/.test(t.slice(0, 2000))) return "report";
    if (/"webprint_bundle"\s*:/.test(t)) return "bundle";
    return "raw";
  }
  return "unknown";
}

/** The `#wp` metadata and the first data row's category of an IR head. */
export function irHead(text) {
  let meta = null, cat = null, catCol = 0, header = false;
  for (const line of text.split("\n").slice(0, 50)) {
    const l = line.replace(/\r$/, "");
    if (!l) continue;
    if (l.startsWith("#wp ")) { if (!meta) { try { meta = JSON.parse(l.slice(4)); } catch { meta = {}; } } continue; }
    const cells = splitCsv(l + "\n")[0] || [];
    if (!header) {
      header = true;
      if (cells.includes("cat") && cells.includes("f00")) { catCol = cells.indexOf("cat"); continue; }
    }
    const c = cells[catCol];
    if (c && c !== SENTINEL && !c.startsWith("~")) { cat = c; break; }
  }
  return { meta, cat };
}

export class FileSource {
  /**
   * @param {{files: Array<{name: string, size?: number, stream(): ReadableStream<Uint8Array>}>,
   *          Gunzip?: Function}} o  Gunzip: fflate's, for multi-member gzip in browsers
   */
  constructor({ files = [], Gunzip = null } = {}) {
    this.kind = "file";
    this.files = files;
    this.Gunzip = Gunzip;
    this.byId = new Map();
  }

  _open(file) {
    return maybeGunzip(() => file.stream(), { Gunzip: this.Gunzip });
  }

  /** [{file, kind, meta?, cat?}] */
  async inspect() {
    const out = [];
    for (const file of this.files) {
      const head = await peek(await this._open(file));
      const kind = classify(file.name, head);
      const e = { file, name: file.name, size: file.size ?? null, kind };
      if (kind === "ir") Object.assign(e, irHead(dec.decode(head)));
      out.push(e);
    }
    return out;
  }

  async plan(req = {}) {
    const items = await this.inspect();
    const slices = [], other = [];
    let estRows = 0;
    const win = [Number(req.earliest ?? -Infinity), Number(req.latest ?? Infinity)];
    for (const it of items) {
      if (it.kind !== "ir") { other.push({ name: it.name, kind: it.kind, size: it.size }); continue; }
      // IR 1 files (web resourceId slot: the last segment only) still read: the slots are the
      // same and the parser derives the last segment from either form (engine/azres.js)
      if (it.meta && it.meta.ir !== undefined && !(Number.isInteger(it.meta.ir) && it.meta.ir >= IR_MIN && it.meta.ir <= IR_VERSION)) {
        other.push({ name: it.name, kind: "ir", size: it.size, error: `IR version ${it.meta.ir}, this app reads ${IR_MIN}-${IR_VERSION}` });
        continue;
      }
      const kind = it.meta?.kind === "extras" || (it.cat && EXTRA.has(it.cat)) ? "extras" : "web";
      if (kind === "extras" && req.extras === false) continue;
      const id = `file-${String(slices.length).padStart(5, "0")}`;
      const w = Array.isArray(it.meta?.window) ? it.meta.window : win;
      const est = it.size ? Math.round(it.size / (/\.gz$/i.test(it.name) ? 55 : 420)) : 0;
      slices.push({ id, kind, earliest: w[0], latest: w[1], window: w, estRows: est,
                    sentinel: false, ownMeta: true, name: it.name,
                    // the file's IR version and its CISA state as the writer recorded it
                    // ({state: "on"|"off", tables: [tag]}; informational: the ~end tag decides)
                    ir: Number.isInteger(it.meta?.ir) ? it.meta.ir : null, cisa: it.meta?.cisa ?? null });
      this.byId.set(id, it.file);
      estRows += est;
    }
    const key = JSON.stringify([req.purpose, win, items.map((i) => [i.name, i.size])]);
    return { id: `${req.purpose || "files"}-${fnv1a(key)}`, purpose: req.purpose || "baseline",
             window: win, pad: 0, slices, estRows, sampled: false, other, source: "file" };
  }

  async open(slice) {
    const f = this.byId.get(slice.id);
    if (!f) throw new Error(`no file for ${slice.id}`);
    return this._open(f);
  }
}

/** A File-like object over bytes (tests; Node). */
export function memoryFile(name, bytes, piece = 1 << 16) {
  return {
    name, size: bytes.length,
    stream() {
      let o = 0;
      return new ReadableStream({
        pull(c) {
          if (o >= bytes.length) { c.close(); return; }
          c.enqueue(bytes.slice(o, o + piece)); o += piece;
        },
      });
    },
  };
}
