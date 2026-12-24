#!/usr/bin/env node
// AppInspect-style checks of the packaged .spl (DESIGN.md 15.3): the mechanical rules Splunk
// Cloud vetting applies to an app's files, plus webprint's own (workers only from the app's
// engine.worker.mjs, no eval or blob: scripts, no external URLs, IPs only from documentation and
// reserved ranges). It does not replace AppInspect; tools/appinspect.sh runs that.
//
//   node tools/check_package.mjs [splunk/dist/webprint-<version>.spl]   (npm run check)
//
// Prints one line per check (PASS / WARN / FAIL) and exits 1 if any check fails.
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { readSpl, parseConf, checkVersions, APP } from "../package.mjs";
import { forbiddenIn, badWorkers, HARMLESS_HOSTS, joinContinuations, cisaTables, strayIpsCisa, urlHostsCisa } from "./rules.mjs";
import { avScan } from "./av_scan.mjs";

const here = dirname(dirname(fileURLToPath(import.meta.url)));
const distDir = join(here, "..", "dist");
// the compiled CISA rule tables: their indicator addresses and reference hosts are detection
// data, allowed only in files that carry the table's digest (rules.mjs cisaTables)
const CISA = cisaTables(join(here, "src", "engine", "generated"));

export function checkPackage(file, { bundlePackages = null } = {}) {
  const results = [];
  const report = (status, check, detail = "") => results.push({ status, check, detail });
  const pass = (c, d) => report("PASS", c, d), warn = (c, d) => report("WARN", c, d), fail = (c, d) => report("FAIL", c, d);
  const ok = (cond, c, d, level = fail) => (cond ? pass(c, d && typeof d === "string" ? "" : "") : level(c, d));

  let entries;
  try { entries = readSpl(readFileSync(file)); pass("archive is a gzipped ustar", basename(file)); }
  catch (e) { fail("archive is a gzipped ustar", e.message); return results; }
  const files = entries.filter((e) => e.type === "0");
  const rel = (e) => e.path.slice(APP.length + 1);
  const get = (p) => files.find((e) => e.path === `${APP}/${p}`);
  const text = (p) => get(p)?.data.toString("utf8");

  // ---- layout
  const roots = new Set(entries.map((e) => e.path.split("/")[0]));
  ok(roots.size === 1 && roots.has(APP), "one top-level folder named after the app id", [...roots].join(", "));
  const unsafe = entries.filter((e) => e.path.startsWith("/") || e.path.split("/").includes(".."));
  ok(!unsafe.length, "no absolute or parent-relative paths", unsafe.map((e) => e.path).join(", "));
  const odd = entries.filter((e) => !["0", "5"].includes(e.type));
  ok(!odd.length, "only regular files and folders (no links or devices)", odd.map((e) => `${e.path} (${e.type})`).join(", "));
  const hidden = entries.filter((e) => e.path.split("/").some((s) => s.startsWith(".")) || /(^|\/)(__MACOSX|Thumbs\.db|desktop\.ini|__pycache__)(\/|$)/.test(e.path));
  ok(!hidden.length, "no hidden files or OS litter", hidden.map((e) => e.path).join(", "));
  const TOP = new Set(["README.md", "LICENSE", "THIRD-PARTY-NOTICES.txt", "app.manifest", "default", "metadata", "appserver", "static"]);
  const top = [...new Set(entries.map((e) => e.path.split("/")[1]).filter(Boolean))].filter((s) => !TOP.has(s));
  ok(!top.length, "only README.md, LICENSE, THIRD-PARTY-NOTICES.txt, app.manifest, default/, metadata/, appserver/, static/", top.join(", "));
  const modes = entries.filter((e) => (e.type === "5" ? e.mode !== 0o755 : e.mode !== 0o644));
  ok(!modes.length, "folders are 0755 and files 0644", modes.map((e) => `${e.path} ${e.mode.toString(8)}`).join(", "));
  const owners = entries.filter((e) => e.uid !== 0 || e.gid !== 0);
  ok(!owners.length, "entries are owned by 0:0", owners.map((e) => e.path).join(", "));
  const BIN = /\.(exe|dll|so|dylib|bin|msi|com|bat|cmd|ps1|sh|py|pyc|pyo|jar|class|war|o|a|lib|pdb|whl|egg|zip|tar|tgz|gz|7z|rar|wasm|map|node)$/i;
  const bins = files.filter((e) => BIN.test(e.path));
  ok(!bins.length, "no binaries, scripts, .wasm, source maps or nested archives", bins.map((e) => e.path).join(", "));
  const elf = files.filter((e) => e.data.length > 4 && (e.data.readUInt32BE(0) === 0x7f454c46 || e.data.readUInt16BE(0) === 0x4d5a || e.data.readUInt32BE(0) === 0x0061736d));
  ok(!elf.length, "no executable or WebAssembly binaries by content", elf.map((e) => e.path).join(", "));
  const NOT = ["bin/", "lib/", "local/", "lookups/", "default/inputs.conf", "default/restmap.conf", "default/web.conf", "default/server.conf", "default/commands.conf",
    "default/indexes.conf", "default/authorize.conf", "default/limits.conf", "default/savedsearches.conf", "default/collections.conf", "metadata/local.meta"];
  const server = entries.filter((e) => NOT.some((n) => rel(e) === n || rel(e).startsWith(n)));
  ok(!server.length, "no bin/, lib/, local/, lookups/, server-side or admin-only .conf files", server.map((e) => e.path).join(", "));

  // ---- conf
  const confs = files.filter((e) => /^default\/[^/]+\.conf$/.test(rel(e)));
  const allowedConf = new Set(["default/app.conf", "default/macros.conf"]);
  const extraConf = confs.filter((e) => !allowedConf.has(rel(e)));
  ok(!extraConf.length, "only app.conf, macros.conf and data/ui/** under default/", extraConf.map(rel).join(", "));
  const otherDefault = files.filter((e) => rel(e).startsWith("default/") && !allowedConf.has(rel(e)) && !rel(e).startsWith("default/data/ui/"));
  ok(!otherDefault.length, "nothing else under default/", otherDefault.map(rel).join(", "));
  for (const c of [...confs, ...files.filter((e) => rel(e).endsWith(".meta"))]) {
    const bad = c.data.toString("utf8").split(/\r?\n/).map((l, i) => [l, i + 1]).filter(([l]) => !/^\s*(#.*)?$/.test(l) && !/^\s*\[[^\]]*\]\s*$/.test(l) && !/^\s*[^=\s][^=]*=/.test(l));
    ok(!bad.length, `${rel(c)} parses as stanzas and key = value lines`, bad.map(([l, i]) => `line ${i}: ${l.slice(0, 60)}`).join("; "));
  }
  const appConf = text("default/app.conf");
  if (!appConf) fail("default/app.conf exists");
  else {
    const a = parseConf(appConf);
    const { errors } = checkVersions(appConf, null);
    ok(!errors.length, "app.conf ids, versions and [install] build agree", errors.join("; "));
    const KNOWN = { install: ["build", "is_configured", "state"], ui: ["is_visible", "label", "show_in_nav"], launcher: ["author", "description", "version"],
      package: ["id", "check_for_updates"], id: ["name", "version"] };
    const unknown = [];
    for (const [s, kv] of Object.entries(a)) {
      if (!KNOWN[s]) { unknown.push(`[${s}]`); continue; }
      for (const k of Object.keys(kv)) if (!KNOWN[s].includes(k)) unknown.push(`[${s}] ${k}`);
    }
    ok(!unknown.length, "app.conf has only the stanzas and keys of DESIGN.md 14", unknown.join(", "));
    ok(!/^(1|true|t|yes|y|on)$/i.test(a.install?.is_configured || ""), "app.conf does not mark setup as done", a.install?.is_configured);
    ok(!a.install?.state, "app.conf does not set [install] state", a.install?.state);
    ok(!!(a.launcher?.author && a.launcher?.description), "app.conf [launcher] author and description are set");
    ok((a.launcher?.description || "").length <= 200, "app.conf [launcher] description is 200 characters or fewer", String((a.launcher?.description || "").length), warn);
    ok((a.ui?.label || "").length >= 5 && (a.ui?.label || "").length <= 80, "app.conf [ui] label is 5-80 characters", a.ui?.label, warn);
    ok(a.package?.check_for_updates === "0", "app.conf [package] check_for_updates = 0 (no update calls to Splunkbase from a private app)", a.package?.check_for_updates, warn);
  }
  const macros = text("default/macros.conf");
  if (macros) {
    const m = parseConf(macros);
    const names = Object.keys(m);
    ok(names.every((n) => /^webprint_[a-z0-9_]+$/.test(n)), "macros are namespaced webprint_*", names.filter((n) => !/^webprint_/.test(n)).join(", "));
    ok(names.every((n) => m[n].definition !== undefined), "every macro has a definition");
    ok(["webprint_ctx_web_ips", "webprint_ctx_extra_ips"].every((n) => names.includes(n)), "the Splunk context macros webprint_ctx_* are generated");
  } else fail("default/macros.conf exists");
  // the Splunk context searches run from the page only: no shipped .conf names an ES object
  // (splunk/DESIGN.md 26.12), so the app never depends on Enterprise Security
  const ES_NAMES = [/`notable`/, /\bip_intel\b/, /index\s*=\s*"?notable\b/, /index\s*=\s*"?risk\b/, /\bthreat_activity\b/];
  const esHits = confs.filter((c) => ES_NAMES.some((r) => r.test(c.data.toString("utf8")))).map(rel);
  ok(!esHits.length, "no default/*.conf names notable, ip_intel, index=notable, index=risk or threat_activity", esHits.join(", "));
  const meta = text("metadata/default.meta");
  if (!meta) fail("metadata/default.meta exists");
  else {
    const m = parseConf(meta);
    const sys = Object.entries(m).filter(([, kv]) => kv.export === "system").map(([s]) => `[${s}]`);
    ok(!sys.length, "default.meta exports nothing system-wide", sys.join(", "));
    const ww = Object.entries(m).filter(([, kv]) => /write\s*:\s*\[\s*\*\s*\]/.test(kv.access ?? "")).map(([s]) => `[${s}]`);
    ok(!ww.length, "default.meta gives write access to admins only", ww.join(", "));
  }
  for (const x of files.filter((e) => e.path.endsWith(".xml"))) {
    try {
      execFileSync("python3", ["-I", "-c", "import sys, xml.etree.ElementTree as E; E.fromstring(sys.stdin.buffer.read())"], { input: x.data, stdio: ["pipe", "ignore", "pipe"] });
      pass(`${rel(x)} is well-formed XML`);
    } catch (e) { fail(`${rel(x)} is well-formed XML`, String(e.stderr || e.message).trim().split("\n").at(-1)); }
    const s = x.data.toString("utf8");
    if (/<dashboard|<form/.test(s)) {
      ok(/<(dashboard|form)[^>]*\bversion="1\.1"/.test(s), `${rel(x)} is a version 1.1 Simple XML dashboard (jQuery 3.5)`);
      const scripts = [...s.matchAll(/\bscript="([^"]+)"/g)].flatMap((mm) => mm[1].split(",")).map((n) => n.trim().replace(/^[^:]+:/, ""));
      const missing = scripts.filter((n) => !get(`appserver/static/${n}`));
      ok(!missing.length, `${rel(x)} scripts exist in appserver/static`, missing.join(", "));
    }
  }
  const nav = text("default/data/ui/nav/default.xml");
  if (nav) {
    const views = new Set(files.filter((e) => /^default\/data\/ui\/views\/[^/]+\.xml$/.test(rel(e))).map((e) => basename(e.path, ".xml")));
    const refs = [...nav.matchAll(/<view\s+name="([^"]+)"/g)].map((mm) => mm[1]);
    const unknown = refs.filter((r) => !views.has(r) && !["search", "datasets", "reports", "alerts", "dashboards"].includes(r));
    ok(!unknown.length, "nav refers only to views that exist", unknown.join(", "));
    ok(/<view[^>]*default="true"/.test(nav), "nav has a default view", "", warn);
  } else fail("default/data/ui/nav/default.xml exists");

  // ---- icons
  for (const [p, px] of Object.entries({ "static/appIcon.png": 36, "static/appIconAlt.png": 36, "static/appIcon_2x.png": 72, "static/appIconAlt_2x.png": 72 })) {
    const f = get(p);
    if (!f) { fail(`${p} exists`); continue; }
    const d = f.data;
    const png = d.length > 24 && d.readUInt32BE(0) === 0x89504e47 && d.toString("latin1", 12, 16) === "IHDR";
    ok(png && d.readUInt32BE(16) === px && d.readUInt32BE(20) === px, `${p} is a ${px}x${px} PNG`, png ? `${d.readUInt32BE(16)}x${d.readUInt32BE(20)}` : "not a PNG");
  }

  // ---- docs and notices
  const readme = get("README.md");
  ok(readme && readme.size > 500, "README.md at the top of the app", readme ? `${readme.size} bytes` : "missing");
  ok(!!get("LICENSE"), "LICENSE at the top of the app");
  const notices = text("THIRD-PARTY-NOTICES.txt");
  ok(!!notices, "THIRD-PARTY-NOTICES.txt at the top of the app");
  if (notices && bundlePackages) {
    const missing = bundlePackages.filter((p) => !notices.includes(`\n${p} `));
    ok(!missing.length, "every bundled package has an entry in THIRD-PARTY-NOTICES.txt", missing.join(", "));
  }
  if (notices) {
    // the CISA-derived indicator tables carry their attribution (design_final.md 7.4)
    const noCredit = CISA.filter((t) => !notices.includes(`Third-party data: cisa-${t.prefix.replace(/^c/, "")}`) || !notices.includes("CISA"));
    ok(!noCredit.length, "THIRD-PARTY-NOTICES.txt credits CISA for every compiled CISA rule table", noCredit.map((t) => t.prefix).join(", ") || CISA.map((t) => t.prefix).join(", "));
  }

  // ---- scripts
  const js = files.filter((e) => /\.(m?js)$/.test(e.path));
  const PAGES = ["appserver/static/pages/webprint.js", "appserver/static/pages/engine.host.mjs", "appserver/static/pages/engine.worker.mjs", "appserver/static/classic_boot.js"];
  ok(PAGES.every((p) => get(p)), "the three bundles and classic_boot.js are present", PAGES.filter((p) => !get(p)).join(", "));
  const extraJs = js.filter((e) => !PAGES.includes(rel(e)));
  ok(!extraJs.length, "no other scripts", extraJs.map(rel).join(", "));
  const shell = text("appserver/static/pages/engine.worker.mjs") || "";
  ok(/^\s*(\/\/[^\n]*\n)*import \{ start \} from "\.\/engine\.host\.mjs";\s*start\(self\);\s*$/.test(shell), "engine.worker.mjs is the three-line shell");
  const forb = [], workers = [], hosts = new Set(), ips = new Set(), longLines = [], nonAscii = [];
  for (const f of js) {
    const s = f.data.toString("utf8");
    for (const h of forbiddenIn(s)) forb.push(`${rel(f)}: ${h}`);
    for (const w of badWorkers(s)) workers.push(`${rel(f)}: ${w}`);
    for (const h of urlHostsCisa(s, CISA)) if (!HARMLESS_HOSTS.has(h)) hosts.add(h);
    for (const ip of strayIpsCisa(s, CISA)) ips.add(`${ip} (${rel(f)})`);
    const longest = s.split("\n").reduce((m, l) => Math.max(m, l.length), 0);
    if (longest > 500) longLines.push(`${rel(f)} ${longest}`);
    if (/[^\x09\x0a\x0d\x20-\x7e]/.test(s)) nonAscii.push(rel(f));
  }
  ok(!forb.length, "no eval, Function(), string timers, document.write, blob:/data: scripts, importScripts, streaming compiles or remote imports", forb.slice(0, 4).join(" | "));
  ok(!workers.length, "workers start only from the app's engine.worker.mjs as module workers", workers.slice(0, 3).join(" | "));
  const wasmOutside = js.filter((f) => /WebAssembly\.(compile|instantiate)\s*\(/.test(f.data.toString("utf8")) && rel(f) !== "appserver/static/pages/engine.host.mjs");
  ok(!wasmOutside.length, "WebAssembly is compiled only in the worker bundle (the embedded kernels)", wasmOutside.map(rel).join(", "));
  const objUrl = js.filter((f) => /createObjectURL/.test(f.data.toString("utf8")) && rel(f) !== "appserver/static/pages/webprint.js");
  ok(!objUrl.length, "object URLs only in the page bundle (downloads, images)", objUrl.map(rel).join(", "));
  ok(!hosts.size, "no external host names in the code (XML namespaces and a shader comment excepted)", [...hosts].join(", "));
  const fetches = [];
  for (const f of js) for (const m of joinContinuations(f.data.toString("utf8")).matchAll(/\bfetch\s*\(\s*(["'`])([^"'`]*)\1/g)) if (/^[a-z]+:/i.test(m[2])) fetches.push(m[2]);
  ok(!fetches.length, "fetch() targets are relative (the Splunk proxy or the demo's data/)", fetches.join(", "));
  ok(!ips.size, "IP literals only from documentation, loopback and reserved ranges", [...ips].slice(0, 10).join(", "));
  ok(!nonAscii.length, "scripts are ASCII (Splunk Web serves them without a charset)", nonAscii.join(", "));
  ok(!longLines.length, "script lines are 500 characters or fewer", `${longLines.join(", ")} (esbuild cannot split long library expressions and string literals)`, warn);
  const textFiles = files.filter((e) => /\.(md|txt|conf|meta|xml)$|LICENSE$/.test(e.path));
  const docIps = new Set();
  for (const f of textFiles) for (const ip of strayIpsCisa(f.data.toString("utf8"), CISA)) docIps.add(`${ip} (${rel(f)})`);
  ok(!docIps.size, "no IP literals outside the allowed ranges in conf and docs", [...docIps].join(", "));

  // ---- size
  const total = files.reduce((a, e) => a + e.size, 0);
  // the antivirus-trigger gate (tools/av_scan.mjs; APPINSPECT.md "AV / Defender hygiene")
  const av = avScan(files.map((e) => ({ path: rel(e), text: e.data.toString("latin1") }))).findings;
  ok(!av.length, "no antivirus triggers (CISA plaintext outside the macros.conf CISA stanzas, cradles, webshell bodies, EICAR, base64 binaries except the pinned kernel)", av.slice(0, 4).map((f) => `${f.path}: ${f.check}`).join(" | "));
  ok(total < 25 * 2 ** 20, "unpacked size under 25 MB", `${(total / 2 ** 20).toFixed(2)} MB`);
  ok(total < 10 * 2 ** 20, "unpacked size under 10 MB", `${(total / 2 ** 20).toFixed(2)} MB`, warn);
  return results;
}

export function summarise(results) {
  const n = (s) => results.filter((r) => r.status === s).length;
  return { pass: n("PASS"), warn: n("WARN"), fail: n("FAIL") };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let file = process.argv[2];
  if (!file) {
    const spls = existsSync(distDir) ? readdirSync(distDir).filter((f) => f.startsWith(`${APP}-`) && f.endsWith(".spl")).sort() : [];
    if (!spls.length) { console.error("no package in splunk/dist/; run npm run package"); process.exit(1); }
    file = join(distDir, spls.at(-1));
  }
  const meta = join(distDir, "bundle-packages.json");
  const bundlePackages = existsSync(meta) ? JSON.parse(readFileSync(meta, "utf8")).packages : null;
  const results = checkPackage(file, { bundlePackages });
  const w = Math.max(...results.map((r) => r.check.length), 10);
  for (const r of results) console.log(`${r.status.padEnd(4)}  ${r.check.padEnd(w)}  ${r.status === "PASS" ? "" : r.detail}`);
  const s = summarise(results);
  console.log(`\n${file}: ${s.pass} passed, ${s.warn} warnings, ${s.fail} failed (heuristic checks, not AppInspect)`);
  process.exit(s.fail ? 1 : 0);
}
