// DemoSource (splunk/DESIGN.md sections 7.1 and 19): the static IR files of docs/demo/data,
// fetched from the page's own origin (a relative base; nothing else is ever fetched). The
// manifest names the baseline and live files, their sha-256 and the Python report's canonical
// digest, which the demo compares with the browser engine's.
import { maybeGunzip, readAll } from "./gunzip.js";
import { fnv1a } from "./plan.js";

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

  async plan(req = {}, { signal } = {}) {
    const m = await this.load(signal);
    const purpose = req.purpose === "live" ? "live" : "baseline";
    const names = (m[purpose] || []).filter((n) => req.extras !== false || !/extras/.test(n));
    const slices = names.map((name, i) => ({
      id: `demo-${purpose}-${i}`, kind: /extras/.test(name) ? "extras" : "web", name,
      earliest: -Infinity, latest: Infinity, window: [-Infinity, Infinity],
      estRows: Object.values(m.files?.[name]?.rows || {}).reduce((a, n) => a + (Number(n) || 0), 0),
      sentinel: true, ownMeta: true,
    }));
    return { id: `demo-${purpose}-${fnv1a(JSON.stringify([m.seed, m.days, names]))}`, purpose,
             window: [-Infinity, Infinity], pad: 0, slices, sampled: false,
             estRows: slices.reduce((a, s) => a + s.estRows, 0), source: "demo", flow: m.flow };
  }

  async open(slice, signal) {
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
}
