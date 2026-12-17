#!/usr/bin/env node
// Packages the Splunk app (DESIGN.md 15.2) as splunk/dist/webprint-<version>.spl: a gzipped
// ustar with one top-level folder named after the app id, the format "Install app from file",
// Splunkbase and the AppInspect API accept.
//
//   node package.mjs [--out <dir>]      (npm run package builds the bundles first)
//
// Reproducible: entries sorted by path, uid/gid 0 with empty owner names, folders 0755 and files
// 0644, one mtime for every entry (SOURCE_DATE_EPOCH, else the last commit
// that touched app/webprint, else 0), gzip header mtime 0 and OS byte
// 255. The same tree gives the same bytes. It leaves out what must never ship (local/,
// metadata/local.meta, hidden files, editor litter), refuses symbolic links and executables,
// checks app.conf against package.json, and reads the archive back to verify it.
import { readFileSync, writeFileSync, readdirSync, lstatSync, mkdirSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { gzipSync, gunzipSync } from "node:zlib";
import { parseArgs } from "node:util";

const here = dirname(fileURLToPath(import.meta.url));
export const APP = "webprint";
const appDir = join(here, "..", "app", APP);

export function parseConf(text) {
  const st = {};
  let cur = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*(#|$)/.test(line)) continue;
    const s = line.match(/^\s*\[([^\]]*)\]\s*$/);
    if (s) { cur = st[s[1]] ??= {}; continue; }
    const kv = line.match(/^\s*([^#=\s][^=]*?)\s*=\s*(.*?)\s*$/);
    if (kv && cur) cur[kv[1]] = kv[2];
  }
  return st;
}

export const SKIP_NAME = /^\.|~$|\.(swp|swo|pyc|pyo|orig|rej|bak|tmp|LEGAL\.txt)$|^(__pycache__|Thumbs\.db|desktop\.ini|__MACOSX|node_modules)$/i;

/** Collect the app tree: [{path, dir, data}], sorted, with the skip and refuse rules. */
export function collect(root = appDir, fail = (m) => { throw new Error(m); }) {
  const entries = [{ path: `${APP}/`, dir: true }];
  const skipped = [];
  (function walk(abs) {
    const rel = relative(root, abs).split("\\").join("/");
    for (const name of readdirSync(abs).sort()) {
      const p = join(abs, name), r = rel ? `${rel}/${name}` : name;
      if (SKIP_NAME.test(name) || r === "local" || r === "metadata/local.meta") { skipped.push(r); continue; }
      const st = lstatSync(p);
      if (st.isSymbolicLink()) fail(`${APP}/${r} is a symbolic link`);
      if (st.isDirectory()) { entries.push({ path: `${APP}/${r}/`, dir: true }); walk(p); }
      else if (st.isFile()) {
        if (st.mode & 0o111) fail(`${APP}/${r} is executable; the app ships no scripts`);
        entries.push({ path: `${APP}/${r}`, dir: false, data: readFileSync(p) });
      } else fail(`${APP}/${r} is not a regular file or folder`);
    }
  })(root);
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { entries, skipped };
}

const enc = new TextEncoder();
function header({ path, dir, data }, mtime, fail) {
  const h = Buffer.alloc(512);
  let name = path, prefix = "";
  if (/[^\x20-\x7e]/.test(path)) fail(`non-ASCII path: ${path}`);
  if (name.length > 100) {
    let i = path.indexOf("/");
    while (i !== -1 && !(i <= 155 && path.length - i - 1 <= 100 && i < path.length - 1)) i = path.indexOf("/", i + 1);
    if (i === -1) fail(`path too long for ustar: ${path}`);
    prefix = path.slice(0, i); name = path.slice(i + 1);
  }
  const put = (off, len, s) => { const b = enc.encode(s); if (b.length > len) fail(`field overflow in ${path}`); h.set(b, off); };
  const oct = (off, len, n) => put(off, len, n.toString(8).padStart(len - 1, "0") + "\0");
  put(0, 100, name);
  oct(100, 8, dir ? 0o755 : 0o644);
  oct(108, 8, 0); oct(116, 8, 0);
  oct(124, 12, dir ? 0 : data.length);
  oct(136, 12, mtime);
  h.fill(0x20, 148, 156);
  put(156, 1, dir ? "5" : "0");
  put(257, 6, "ustar\0"); put(263, 2, "00");
  oct(329, 8, 0); oct(337, 8, 0);
  put(345, 155, prefix);
  let sum = 0; for (const b of h) sum += b;
  put(148, 8, sum.toString(8).padStart(6, "0") + "\0 ");
  return h;
}

/** The .spl bytes for the entries: ustar padded to a 10 KiB record, gzip level 9, fixed header. */
export function makeSpl(entries, mtime = 0, fail = (m) => { throw new Error(m); }) {
  const parts = [];
  for (const e of entries) {
    parts.push(header(e, mtime, fail));
    if (!e.dir) { parts.push(e.data); const pad = (512 - (e.data.length % 512)) % 512; if (pad) parts.push(Buffer.alloc(pad)); }
  }
  parts.push(Buffer.alloc(1024));
  let tar = Buffer.concat(parts);
  const RECORD = 10240;
  if (tar.length % RECORD) tar = Buffer.concat([tar, Buffer.alloc(RECORD - (tar.length % RECORD))]);
  const gz = gzipSync(tar, { level: 9 });
  gz.writeUInt32LE(0, 4);       // header mtime 0
  gz[9] = 255;                  // OS unknown: the same bytes on every platform
  return { tar, spl: gz };
}

/** Read a .spl back: [{path, type, mode, size, data}] (verifies checksums). */
export function readSpl(spl) {
  const back = gunzipSync(spl);
  const out = [];
  for (let off = 0; off + 512 <= back.length;) {
    const h = back.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const str = (a, l) => h.subarray(a, a + l).toString("latin1").replace(/\0.*$/s, "");
    const size = parseInt(str(124, 12), 8) || 0;
    let sum = 0; for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i];
    if (sum !== parseInt(str(148, 8), 8)) throw new Error(`bad checksum at ${str(0, 100)}`);
    const pre = str(345, 155);
    out.push({ path: pre ? `${pre}/${str(0, 100)}` : str(0, 100), type: str(156, 1) || "0", mode: parseInt(str(100, 8), 8),
      uid: parseInt(str(108, 8), 8), gid: parseInt(str(116, 8), 8), mtime: parseInt(str(136, 12), 8), size, data: back.subarray(off + 512, off + 512 + size) });
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}

export function checkVersions(conf, pkgVersion) {
  const st = parseConf(conf);
  const v = st.id?.version;
  const errs = [];
  if (st.package?.id !== APP) errs.push(`app.conf [package] id is ${st.package?.id}, expected ${APP}`);
  if (st.id?.name !== APP) errs.push(`app.conf [id] name is ${st.id?.name}, expected ${APP}`);
  if (!/^\d+\.\d+\.\d+$/.test(v ?? "")) errs.push(`app.conf [id] version "${v}" is not MAJOR.MINOR.PATCH`);
  else {
    if (st.launcher?.version !== v) errs.push(`app.conf [launcher] version ${st.launcher?.version} differs from [id] version ${v}`);
    const [a, b, c] = v.split(".").map(Number);
    const build = String(a * 10000 + b * 100 + c);
    if (st.install?.build !== build) errs.push(`app.conf [install] build is ${st.install?.build}; for ${v} it must be ${build}`);
    if (pkgVersion && pkgVersion !== v) errs.push(`package.json version ${pkgVersion} differs from app.conf ${v}`);
  }
  return { version: v, errors: errs };
}

/** The time of the last commit that touched the app, else 0 (no git): one stamp for every entry. */
function lastCommitTime() {
  try {
    const t = Number(execFileSync("git", ["log", "-1", "--format=%ct", "--", "."], { cwd: appDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim());
    return Number.isInteger(t) && t > 0 ? t : 0;
  } catch { return 0; }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { values: o } = parseArgs({ options: { out: { type: "string", default: join(here, "..", "dist") } } });
  const fail = (m) => { console.error(`package: ${m}`); process.exit(1); };
  const pkg = JSON.parse(readFileSync(join(here, "package.json"), "utf8"));
  const { version, errors } = checkVersions(readFileSync(join(appDir, "default", "app.conf"), "utf8"), pkg.version);
  if (errors.length) fail(errors.join("; "));
  const { entries, skipped } = collect(appDir, fail);
  for (const s of skipped) console.error(`  skipped ${APP}/${s}`);
  for (const need of ["default/app.conf", "default/macros.conf", "metadata/default.meta", "README.md", "LICENSE", "THIRD-PARTY-NOTICES.txt",
    "appserver/static/pages/webprint.js", "appserver/static/pages/engine.host.mjs", "appserver/static/pages/engine.worker.mjs"]) {
    if (!entries.some((e) => e.path === `${APP}/${need}`)) fail(`${APP}/${need} is missing (run npm run build?)`);
  }
  let mtime = process.env.SOURCE_DATE_EPOCH !== undefined ? Number(process.env.SOURCE_DATE_EPOCH) : lastCommitTime();
  if (!Number.isInteger(mtime) || mtime < 0) fail("SOURCE_DATE_EPOCH must be a non-negative integer");
  const { tar, spl } = makeSpl(entries, mtime, fail);
  const back = readSpl(spl);
  if (back.length !== entries.length) fail(`read back ${back.length} entries, wrote ${entries.length}`);
  back.forEach((b, i) => {
    const e = entries[i];
    if (b.path !== e.path) fail(`read back ${b.path}, wrote ${e.path}`);
    if (!e.dir && !b.data.equals(e.data)) fail(`content of ${b.path} differs on read-back`);
  });
  mkdirSync(o.out, { recursive: true });
  const file = join(o.out, `${APP}-${version}.spl`);
  writeFileSync(file, spl);
  const sha = createHash("sha256").update(spl).digest("hex");
  writeFileSync(`${file}.sha256`, `${sha}  ${APP}-${version}.spl\n`);
  console.log(`${relative(process.cwd(), file) || file}: ${entries.filter((e) => !e.dir).length} files, ${(tar.length / 1024).toFixed(0)} KiB unpacked, `
    + `${(spl.length / 1024).toFixed(0)} KiB packed\nsha256 ${sha}`);
}
