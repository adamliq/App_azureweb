// DemoSource (splunk/DESIGN.md sections 7.1 and 19): the static IR files of docs/demo/data,
// fetched from the page's own origin (a relative base; nothing else is ever fetched). The
// manifest names the baseline and live files, their sha-256 and the Python report's canonical
// digest, which the demo compares with the browser engine's.
import { maybeGunzip, readAll } from "./gunzip.js";
import { fnv1a } from "./plan.js";
import { IrReader, formatRow, HEADER, SENTINEL } from "../engine/ir.js";
import { targetRowKeep, TARGET_CIDR_RE } from "./spl.js";

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(bytes) {
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}

export class DemoSource {
  /**
   * @param {{base?: string, fetchImpl?: Function, Gunzip?: Function, verify?: boolean}} o
   *   base: relative URL of the data directory (default "demo/data/")
   *   verify: check each file's sha-256 against the manifest (buffers the file)
   */
  constructor({ base = "demo/data/", fetchImpl = (...a) => fetch(...a), Gunzip = null, verify = false } = {}) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(base) || base.startsWith("//")) throw new Error("demo base must be a relative path");
    this.kind = "demo";
    this.base = base.endsWith("/") ? base : base + "/";
    this.fetch = fetchImpl;
    this.Gunzip = Gunzip;
    this.verify = verify;
    this.manifest = null;
  }

  async _get(name, signal) {
    if (!/^[A-Za-z0-9_.-]+$/.test(name) || name.includes("..")) throw new Error(`bad demo file name ${name}`);
    const res = await this.fetch(this.base + name, { credentials: "same-origin", signal });
    if (!res.ok) throw new Error(`demo file ${name}: HTTP ${res.status}`);
    return res;
  }

  async load(signal) {
    if (!this.manifest) this.manifest = await (await this._get("manifest.json", signal)).json();
    return this.manifest;
  }

  async config(signal) {
    const m = await this.load(signal);
    return (await this._get(m.config, signal)).json();
  }

  /** The Python report (canonical JSON text) for the comparison the demo page shows. */
  async pythonReport(signal) {
    const m = await this.load(signal);
    const res = await this._get(m.report.file, signal);
    const bytes = await readAll(await maybeGunzip(() => res.body, { Gunzip: this.Gunzip }));
    return new TextDecoder().decode(bytes);
  }

  /**
   * req: {purpose, extras, target?: string[] (normalised CIDRs, engine/target.js)}. A target
   * (splunk/DESIGN.md 22) marks the web slices: open() then keeps only the web rows that name a
   * target address, as the targeted SPL search does (ir.target_row_keep); extras stay whole.
   */
  async plan(req = {}, { signal } = {}) {
    const m = await this.load(signal);
    const purpose = req.purpose === "live" ? "live" : "baseline";
    const target = Array.isArray(req.target) && req.target.length ? [...req.target] : null;
    if (target && purpose === "baseline") throw new Error("a baseline takes no target");
    if (target && !target.every((c) => typeof c === "string" && TARGET_CIDR_RE.test(c))) throw new Error("demo plan: the target must be normalised CIDRs");
    const names = (m[purpose] || []).filter((n) => req.extras !== false || !/extras/.test(n));
    const slices = names.map((name, i) => {
      const kind = /extras/.test(name) ? "extras" : "web";
      return { id: `demo-${purpose}-${i}`, kind, name,
        earliest: -Infinity, latest: Infinity, window: [-Infinity, Infinity],
        estRows: Object.values(m.files?.[name]?.rows || {}).reduce((a, n) => a + (Number(n) || 0), 0),
        sentinel: true, ownMeta: true, ...(target && kind === "web" ? { target } : {}) };
    });
    return { id: `demo-${purpose}-${fnv1a(JSON.stringify([m.seed, m.days, names, ...(target ? [target] : [])]))}`, purpose,
             window: [-Infinity, Infinity], pad: 0, slices, sampled: false,
             estRows: slices.reduce((a, s) => a + s.estRows, 0), source: "demo", flow: m.flow,
             ...(target ? { target } : {}) };
  }

  async open(slice, signal) {
    if (slice.target) return this._openTargeted(slice, signal);
    const res = await this._get(slice.name, signal);
    if (this.verify) {
      const want = this.manifest?.files?.[slice.name]?.sha256;
      const buf = new Uint8Array(await res.arrayBuffer());
      if (want && await sha256Hex(buf) !== want) throw new Error(`demo file ${slice.name}: sha-256 differs from the manifest`);
      return maybeGunzip(() => new ReadableStream({ start(c) { c.enqueue(buf); c.close(); } }),
        { Gunzip: this.Gunzip });
    }
    // a second open (multi-member fallback) fetches again
    let first = res.body;
    return maybeGunzip(async () => {
      if (first) { const b = first; first = null; return b; }
      return (await this._get(slice.name, signal)).body;
    }, { Gunzip: this.Gunzip });
  }

  /** A web slice of a targeted plan: the file's meta line, the header and the kept rows. */
  async _openTargeted(slice, signal) {
    const res = await this._get(slice.name, signal);
    const raw = new Uint8Array(await res.arrayBuffer());
    const want = this.verify ? this.manifest?.files?.[slice.name]?.sha256 : null;
    if (want && await sha256Hex(raw) !== want) throw new Error(`demo file ${slice.name}: sha-256 differs from the manifest`);
    const plain = await readAll(await maybeGunzip(() => new ReadableStream({ start(c) { c.enqueue(raw); c.close(); } }),
      { Gunzip: this.Gunzip }));
    const out = [];
    const rd = new IrReader((row) => { if (targetRowKeep(row, slice.target)) out.push(formatRow(row)); });
    rd.push(new TextDecoder().decode(plain));
    rd.end();
    const complete = rd.complete;
    const meta = rd.meta ? `#wp ${JSON.stringify({ ...rd.meta, target: slice.target })}\n` : "";
    const text = meta + formatRow(HEADER) + out.join("") + (complete ? formatRow([SENTINEL]) : "");
    const bytes = new TextEncoder().encode(text);
    return new ReadableStream({ start(c) { c.enqueue(bytes); c.close(); } });
  }
}
