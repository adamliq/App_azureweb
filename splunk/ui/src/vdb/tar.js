// ustar archives (DESIGN.md 11.4): state export/import. Deterministic output (entries sorted,
// uid/gid 0, empty owner names, files 0644, directories 0755, fixed mtime) so two exports of
// the same state are identical; the reader validates headers and rejects absolute paths,
// "..", links and oversized archives.

const te = new TextEncoder();
const td = new TextDecoder();

function octal(n, width) { return n.toString(8).padStart(width - 1, "0") + "\0"; }

function header(name, size, mode, mtime, type) {
  const h = new Uint8Array(512);
  let prefix = "";
  let nm = name;
  if (te.encode(nm).length > 100) {
    const cut = nm.lastIndexOf("/", 155);
    if (cut <= 0 || te.encode(nm.slice(cut + 1)).length > 100) throw new Error(`tar: path too long: ${name}`);
    prefix = nm.slice(0, cut); nm = nm.slice(cut + 1);
  }
  const put = (s, off, len) => { const b = te.encode(s); h.set(b.subarray(0, len), off); };
  put(nm, 0, 100);
  put(octal(mode, 8), 100, 8);
  put(octal(0, 8), 108, 8);
  put(octal(0, 8), 116, 8);
  put(octal(size, 12), 124, 12);
  put(octal(mtime, 12), 136, 12);
  h.fill(0x20, 148, 156);
  h[156] = type.charCodeAt(0);
  put("ustar\0", 257, 6);
  put("00", 263, 2);
  put(prefix, 345, 155);
  let sum = 0;
  for (const b of h) sum += b;
  put(octal(sum, 7) + " ", 148, 8);
  return h;
}

/** entries: [{path, bytes}] (directories are implied and written first). */
export function tarPack(entries, { mtime = 0 } = {}) {
  const dirs = new Set();
  for (const e of entries) {
    const parts = e.path.split("/");
    for (let i = 1; i < parts.length; i++) dirs.add(parts.slice(0, i).join("/") + "/");
  }
  const all = [...[...dirs].map((d) => ({ path: d, dir: true })), ...entries.map((e) => ({ ...e }))]
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const blocks = [];
  let n = 0;
  for (const e of all) {
    const size = e.dir ? 0 : e.bytes.length;
    blocks.push(header(e.path, size, e.dir ? 0o755 : 0o644, mtime, e.dir ? "5" : "0"));
    n += 512;
    if (!e.dir) {
      const pad = new Uint8Array(Math.ceil(size / 512) * 512);
      pad.set(e.bytes);
      blocks.push(pad); n += pad.length;
    }
  }
  blocks.push(new Uint8Array(1024)); n += 1024;
  const out = new Uint8Array(n);
  let o = 0;
  for (const b of blocks) { out.set(b, o); o += b.length; }
  return out;
}

const str = (b, off, len) => { let e = off; while (e < off + len && b[e]) e++; return td.decode(b.subarray(off, e)); };

/** [{path, bytes}] of the regular files of a ustar archive. */
export function tarUnpack(bytes, { maxBytes = 4 * 2 ** 30, maxEntries = 200000 } = {}) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length > maxBytes) throw new Error("tar: archive too large");
  const out = [];
  let off = 0;
  while (off + 512 <= b.length) {
    const h = b.subarray(off, off + 512);
    if (h.every((x) => x === 0)) break;
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
    const want = parseInt(str(h, 148, 8).trim() || "x", 8);
    if (sum !== want) throw new Error(`tar: bad header checksum at ${off}`);
    const name = str(h, 0, 100), prefix = str(h, 345, 155);
    const path = prefix ? `${prefix}/${name}` : name;
    const size = parseInt(str(h, 124, 12).trim() || "0", 8);
    const type = String.fromCharCode(h[156] || 0x30);
    if (!Number.isFinite(size) || size < 0) throw new Error(`tar: bad size for ${path}`);
    if (path.startsWith("/") || path.split("/").includes("..")) throw new Error(`tar: unsafe path ${path}`);
    off += 512;
    if (off + size > b.length) throw new Error(`tar: truncated entry ${path}`);
    if (type === "0" || type === "\0") out.push({ path, bytes: b.slice(off, off + size) });
    else if (type === "5") { /* directory */ }
    else if (type === "x" || type === "g") { /* pax headers: ignored (GNU/BSD tar adds them) */ }
    else throw new Error(`tar: unsupported entry type ${JSON.stringify(type)} for ${path}`);
    if (out.length > maxEntries) throw new Error("tar: too many entries");
    off += Math.ceil(size / 512) * 512;
  }
  return out;
}
