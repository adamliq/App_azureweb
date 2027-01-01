// The Python state directory protocol on a browser Fs (DESIGN.md 11.3, engine.State.save):
// write vNNNN.tmp/, rename it to vNNNN/, write CURRENT.tmp and rename it onto CURRENT, keep the
// KEEP_VERSIONS newest versions. An interrupted save leaves the old version current; a
// leftover vNNNN.tmp/ is removed by the next save.

import { withLock, announce } from "./locks.js";
import { tarPack, tarUnpack } from "./tar.js";
import { gzipBytes, gunzipBytes } from "./gz.js";
import { decodeNpy } from "./npy.js";
import { SparseStore } from "./store.js";
import { checkSampling } from "../engine/sampling.js";

export const KEEP_VERSIONS = 3;
export const NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;
const td = new TextDecoder();
const te = new TextEncoder();
const vname = (v) => `v${String(v).padStart(4, "0")}`;

export function checkName(name) {
  if (!NAME_RE.test(name)) throw new Error(`invalid baseline name ${JSON.stringify(name)} (letters, digits, _ and -, at most 64)`);
  return name;
}

export async function currentVersion(fs, dir) {
  let b = await fs.read(`${dir}/CURRENT`);
  if (!b) {
    // a save interrupted while switching CURRENT (an engine whose rename is remove-then-move)
    // leaves CURRENT.tmp naming a complete version: that version is current
    const t = await fs.read(`${dir}/CURRENT.tmp`);
    if (!t) return null;
    const n = td.decode(t).trim();
    if (!/^v\d{4,}$/.test(n) || !(await fs.list(`${dir}/${n}`)).length) return null;
    b = t;
  }
  const name = td.decode(b).trim();
  if (!/^v\d{4,}$/.test(name)) throw new Error(`${dir}/CURRENT names ${JSON.stringify(name)}`);
  return name;
}

/** Save files {relative path → bytes} as the next version of dir; returns the version number. */
export async function saveVersion(fs, dir, files, { version = 0, keep = KEEP_VERSIONS, lock = null } = {}) {
  const run = async () => {
    const cur = await currentVersion(fs, dir);
    const v = Math.max(version, cur ? Number(cur.slice(1)) : 0) + 1;
    const name = vname(v);
    const tops = new Set((await fs.list(dir)).map((p) => p.slice(dir.length + 1).split("/")[0]));
    for (const t of tops) if (/^v\d{4,}\.tmp$/.test(t)) await fs.remove(`${dir}/${t}`);
    const tmp = `${dir}/${name}.tmp`;
    await fs.remove(tmp);
    for (const [rel, bytes] of Object.entries(files).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      await fs.write(`${tmp}/${rel}`, bytes);
    }
    await fs.rename(tmp, `${dir}/${name}`);
    await fs.write(`${dir}/CURRENT.tmp`, te.encode(name + "\n"));
    await fs.rename(`${dir}/CURRENT.tmp`, `${dir}/CURRENT`);
    await prune(fs, dir, keep);
    announce({ type: "stateChanged", dir, version: v });
    return v;
  };
  return lock ? withLock(lock, "exclusive", run) : run();
}

export async function versions(fs, dir) {
  const names = new Set();
  for (const p of await fs.list(dir)) {
    const top = p.slice(dir.length + 1).split("/")[0];
    if (/^v\d{4,}$/.test(top)) names.add(top);
  }
  return [...names].sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)));
}

async function prune(fs, dir, keep) {
  const vs = await versions(fs, dir);
  for (const v of vs.slice(0, Math.max(0, vs.length - keep))) await fs.remove(`${dir}/${v}`);
}

/** {name, version, files: sorted relative paths, get(rel)} of the current version, or null. */
export async function openCurrent(fs, dir) {
  const name = await currentVersion(fs, dir);
  if (!name) return null;
  const base = `${dir}/${name}`;
  const files = (await fs.list(base)).map((p) => p.slice(base.length + 1));
  if (!files.length) throw new Error(`${dir}: CURRENT names ${name}, which is missing`);
  return { name, version: Number(name.slice(1)), files, get: (rel) => fs.read(`${base}/${rel}`) };
}

export async function listBaselines(fs, root = "baselines") {
  const names = new Set();
  for (const p of await fs.list(root)) {
    const parts = p.slice(root.length + 1).split("/");
    if (parts[1] === "CURRENT" && NAME_RE.test(parts[0])) names.add(parts[0]);
    else if (parts[1] === "CURRENT.tmp" && NAME_RE.test(parts[0]) && !names.has(parts[0])) {
      if (await currentVersion(fs, `${root}/${parts[0]}`).catch(() => null)) names.add(parts[0]);
    }
  }
  return [...names].sort();
}

/** tar.gz of the current version: <name>/CURRENT and <name>/vNNNN/... ("tar -xzf" then
 * "webprint detect --state <name>" works). */
export async function exportState(fs, dir, name) {
  const cur = await openCurrent(fs, dir);
  if (!cur) throw new Error(`${dir}: nothing to export`);
  const entries = [{ path: `${name}/CURRENT`, bytes: te.encode(cur.name + "\n") }];
  for (const rel of cur.files) entries.push({ path: `${name}/${cur.name}/${rel}`, bytes: await cur.get(rel) });
  return gzipBytes(tarPack(entries));
}

/** Validate a state tar(.gz) and save it as the next version of dir. Returns {version, files}. */
export async function importState(fs, dir, bytes, { lock = null, maxBytes = 4 * 2 ** 30 } = {}) {
  let raw = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (raw[0] === 0x1f && raw[1] === 0x8b) raw = await gunzipBytes(raw);
  const entries = tarUnpack(raw, { maxBytes });
  const cur = entries.find((e) => /^(?:[^/]+\/)?CURRENT$/.test(e.path));
  if (!cur) throw new Error("state archive: no CURRENT file");
  const top = cur.path.includes("/") ? cur.path.split("/")[0] + "/" : "";
  const vn = td.decode(cur.bytes).trim();
  if (!/^v\d{4,}$/.test(vn)) throw new Error(`state archive: CURRENT names ${JSON.stringify(vn)}`);
  const base = `${top}${vn}/`;
  const files = {};
  for (const e of entries) if (e.path.startsWith(base)) files[e.path.slice(base.length)] = e.bytes;
  await validateState(files);
  const version = await saveVersion(fs, dir, files, { lock });
  return { version, files: Object.keys(files).length };
}

/** Structural checks of a Python state version (DESIGN.md 11.4): state.json, every .npy header,
 * and the vector store's CSR invariants (it must load). Throws with the reason. */
export async function validateState(files) {
  const sj = files["state.json"];
  if (!sj) throw new Error("state: state.json is missing");
  let meta;
  try { meta = JSON.parse(td.decode(sj)); } catch (e) { throw new Error(`state: state.json is not JSON (${e.message})`); }
  // format 3: a sampled baseline (0.1.8 R7), with its sampling block; exact states stay 2
  if (!meta || typeof meta !== "object" || (meta.format !== 2 && meta.format !== 3)) throw new Error(`state: format ${meta?.format}, expected 2 or 3`);
  if (meta.format === 3 || meta.sampling !== undefined) {
    if (meta.format !== 3) throw new Error("state: a sampled state must be format 3");
    try { meta.sampling = checkSampling(meta.sampling); } catch (e) { throw new Error(`state: ${e.message}`); }
  }
  for (const [p, b] of Object.entries(files)) {
    if (p.split("/").includes("..") || p.startsWith("/")) throw new Error(`state: unsafe path ${p}`);
    if (p.endsWith(".npy")) {
      try { decodeNpy(b); } catch (e) { throw new Error(`state: ${p}: ${e.message}`); }
    }
  }
  if (Object.keys(files).some((p) => p.startsWith("vectors/"))) {
    try { await SparseStore.fromFiles((p) => files[`vectors/${p}`] ?? null); } catch (e) { throw new Error(`state: vectors: ${e.message}`); }
  }
  return meta;
}
