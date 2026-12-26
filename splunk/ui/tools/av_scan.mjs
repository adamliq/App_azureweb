#!/usr/bin/env node
// The antivirus-trigger gate (splunk/APPINSPECT.md "AV / Defender hygiene"): what a Defender-style
// heuristic or signature scan of the package would most likely react to, checked mechanically.
// build.mjs runs it on the bundles (fails the build), tools/check_package.mjs on the .spl
// (fails `npm run gate` / `npm run release`).
//
//   node tools/av_scan.mjs [APP_DIR | FILE.spl] [--no-clamav]      (npm run avscan)
//
// Default target: splunk/app/webprint. Fails (exit 1) on:
//  1. CISA plaintext: an indicator value or needle (6+ characters), the rule's title or
//     description, an ipset or egress entry of a bundled table, in any packaged file. Allowed:
//     default/macros.conf inside the webprint_cisa_core / _web / _extras stanzas (Splunk's
//     match() needs the literal regex), the rule title in THIRD-PARTY-NOTICES.txt (attribution)
//     and the reviewed ordinary words of REVIEWED_WORDS. Each string is looked for as written and
//     as a string literal writes it (needleForms), in the text read as latin1 and as UTF-8, with
//     and without the line continuations joined. The tables themselves ship wp-r18-v1
//     encoded (src/engine/r18.js), so the bundles must carry none of it.
//  2. curated triggers (PATTERNS): EICAR, AMSI/ETW bypass names, the LSASS credential dumping
//     tool family, PowerShell download cradles and encoded command lines, certutil downloads,
//     the Log4Shell JNDI literal, webshell bodies, reverse shells, miner markers, DDE / CSV
//     formula payloads, base64 PE/ELF/gzip/zip headers; and any base64 run of 1000+ characters or base64 WebAssembly module except the
//     one inline kernel module, pinned by the sha256 of its bytes (WASM_SHA256; DESIGN.md D11).
// Profiles: --demo scans docs/demo (the GitHub Pages demo) with each .gz member decompressed
// (Defender unpacks gzip); its data/ reports carry the matched rule's text by design, so check 1
// covers the demo's bundles only. --repo scans the git-tracked files under REPO_ROOTS (a Windows
// clone is scanned whole) with .gz members decompressed, for check 2 only: the Python engine and
// the tests carry the plaintext tables, and the IR fixtures long synthetic runs, on purpose.
// It only reports the public-looking IPv4 literals per script (rules.mjs strayIpsCisa checks
// them). When clamscan is on PATH the CLI also runs ClamAV (--heuristic-alerts --detect-pua) on
// the files and fails only on a detection; a missing ClamAV prints a skip line.
//
// Its own pattern list is stored wp-r18-v1 encoded and decoded at start, so this file is not a
// trigger file itself. Unavoidable detection vocabulary (single tool or shell names inside
// regexes and sets: powershell.exe, cmd.exe, scanner user agents) is deliberately not flagged.
import { readFileSync, readdirSync, statSync, mkdtempSync, writeFileSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { join, dirname, relative, basename } from "node:path";
import { tmpdir } from "node:os";
import { gunzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { r18, decodeTable } from "../src/engine/r18.js";
import { joinContinuations } from "./rules.mjs";

const here = dirname(dirname(fileURLToPath(import.meta.url)));
const GENERATED = join(here, "src", "engine", "generated");

/** sha256 of the inline WebAssembly module (src/wasm/kernels.gen.js KERNELS_B64, decoded) */
export const WASM_SHA256 = "139519ef2eec661ee64f0e93eaaf0d1e3cb898cb7c722fe47904addef9f08d56";
export const MIN_LEN = 6;
export const MAX_B64_RUN = 1000;
export const CISA_STANZAS = Object.freeze(["webprint_cisa_core", "webprint_cisa_web", "webprint_cisa_extras"]);

// [name, wp-r18-v1 encoded regex source, flags]
const ENCODED = [
  ["EICAR test file", "9[\\CN@%C!B0K|RYVS-GFRG-FHEVIVGAN-QENQANGF-ENPVR", ""],
  ["AMSI/ETW bypass name", "rgveJgariRjgR|)fyvgH|abvffrFarcB|ersshOanpF|qryvnSgvaV:?(vfzn", "i"],
  ["credential dumping tool family", "czhqvavz}59,5{]a\\^[?)yyq~\\:?(fpifzbp|czhQrgveJczhQvavZ|thorq::rtryvivec|vjvxyvgart|czhqnfy|fqebjffncabtby|nfyehxrf|mgnxvzvz", "i"],
  ["PowerShell expression-alias call", "(\\*f\\KRVo\\", ""],
  ["PowerShell download cradle", "tavegF91rfnOzbeS|garvyPorJ~\\grA|tavegFqnbyajbQ|abvffreckR-rxbiaV", "i"],
  ["encoded command (-enc + base64)", "}7,5{=},16{]/+4-5m-nM-N[+f\\)qanzzbpqrqbpar|bpar|par|ar|pr|r:?(-f\\", "i"],
  ["certutil download command line", ":?fcggu}53,5{]a\\^[rupnpyeh-}53,5{]a\\^[?)rkr~\\:?(yvghgerp", "i"],
  ["PowerShell encoded command line", "},3{F\\+f\\?)qanzzbpqrqbpa|?pa|p:?(r-f\\}53,5{]'\"\\a\\^[?)rkr~\\:?(yyruferjbc", "i"],
  ["Log4Shell JNDI literal", ":vqaw{\\$\\", "i"],
  ["webshell body", ")RVXBBP|GFRHDRE|GFBC|GRT:?(_$\\*f\\(\\*f\\)prkr_yyruf|heugffnc|zrgflf|gerffn|ynir:?(|cuc?\\<", "i"],
  ["reverse shell", "o\\v- ufnoo\\|/cpg/irq/", ""],
  ["miner marker", "rivuavbp|gutvabgclep|cpg+\\zhgnegf", "i"],
  ["DDE / CSV formula payload", "]|([*f\\)YZKGEBCZV|RPVIERFORJ|YRPKRFZ|RQQ:?(*f\\=|o\\BGHNRQQo\\|+q\\}8,6{]M-N[!*f\\'*]a\\'^['*f\\|\\+]~_4-5m-nM-N[|!*f\\'*]a\\'^['*f\\|\\*]~_4-5m-nM-N[*f\\]-@+=[*f\\)]'\"g\\;,e\\a\\[|^:?(", "i"],
  ["base64 PE/ELF/gzip/zip header", "},76{]/+4-5m-nM-N[)OQfRH|Vf9U|EZI5s|NbIG|DcIG|DdIG:?()]/+4-5m-nM-N[!<?(", ""],
];
/** the decoded trigger patterns: [name, RegExp] */
export const PATTERNS = Object.freeze(ENCODED.map(([n, src, f]) => [n, new RegExp(r18(src), f + "g")]));
const WASM_RE = new RegExp(r18("DomSTN") + "[A-Za-z0-9+/]*={0,2}", "g");
const B64_RUN = new RegExp(`[A-Za-z0-9+/]{${MAX_B64_RUN},}={0,2}`, "g");
// indicator values that are ordinary words of the code and docs (the engine compares a matched id's
// value with the keyword; the README names the weak keywords): reviewed, stored encoded
const REVIEWED_WORDS = new Set(["abvffrf", "GHCGHB_QRGFHEGAH", "qnzznm"].map(r18));
const IPV4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g;

/** the decoded bundled CISA tables of a generated/ folder */
export function loadTables(dir = GENERATED) {
  let names = [];
  try { names = readdirSync(dir).filter((n) => /^cisa_c\d+\.json$/.test(n)).sort(); } catch { return []; }
  return names.map((n) => {
    const w = JSON.parse(readFileSync(join(dir, n), "utf8"));
    return typeof w.encoding === "string" ? decodeTable(w) : w;
  });
}

const cpLen = (s) => [...s].length;
/** The plaintext strings (6+ code points) of a table the package must not carry outside the
 * allowed places: {needles: [string], title: string} */
export function cisaStrings(t) {
  const s = new Set();
  for (const i of t.indicators || []) { s.add(i.value); for (const n of i.needles || []) s.add(n); }
  if (t.rule) { s.add(t.rule.title); s.add(t.rule.description); }
  for (const x of [...(t.ipset?.v4 || []), ...(t.ipset?.v6 || []), ...(t.egress || [])]) s.add(x);
  const needles = [...s].filter((x) => typeof x === "string" && cpLen(x) >= MIN_LEN && !REVIEWED_WORDS.has(x)).sort();
  return { needles, title: t.rule?.title || null };
}

/** macros.conf text without the CISA stanzas (their match() regexes need the literal values) */
export function stripCisaStanzas(conf) {
  const out = [];
  let skip = false;
  for (const line of conf.split("\n")) {
    const m = /^\s*\[([^\]]*)\]\s*$/.exec(line);
    if (m) skip = CISA_STANZAS.includes(m[1]);
    out.push(skip ? "" : line);
  }
  return out.join("\n");
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const ctx = (text, i, n) => JSON.stringify(text.slice(Math.max(0, i - 30), i + Math.min(n, 60) + 30));

/**
 * Scan packaged files. files: [{path (app-relative, "/" separated), text (string; binary files
 * as latin1)}]; tables: decoded CISA tables (loadTables()). -> {findings: [{path, check, detail}],
 * info: [{path, publicIpv4}]}
 */
export function avScan(files, { tables = loadTables(), wasmSha256 = WASM_SHA256, cisa = true, binaries = true } = {}) {
  const findings = [], info = [];
  const add = (path, check, detail) => findings.push({ path, check, detail });
  // cisa: false, or a predicate of the path, skips check 1 (the repo profile; the demo's report
  // data); binaries: false skips the base64 run and WebAssembly checks (the repo profile)
  const sets = cisa ? tables.map(cisaStrings) : [];
  const cisaFor = typeof cisa === "function" ? cisa : () => true;
  const forms = new Map();
  for (const f of files) {
    const base = basename(f.path);
    const macros = f.path === "default/macros.conf" || f.path.endsWith("/default/macros.conf");
    let text = joinContinuations(f.text);
    if (macros) text = stripCisaStanzas(text);
    // 1. CISA plaintext: each needle as written and as a JS/JSON string literal writes it, in the
    // text with its line continuations joined and as stored (a needle can end in a backslash),
    // each as read (latin1) and, for a file with non-ASCII bytes, decoded as UTF-8
    const texts = [text];
    const raw = macros ? stripCisaStanzas(f.text) : f.text;
    if (raw !== text) texts.push(raw);
    for (const t of texts.slice()) {
      if (!/[\x80-\xff]/.test(t)) continue;
      const u = Buffer.from(t, "latin1").toString("utf8");
      if (u !== t) texts.push(u);
    }
    for (const s of cisaFor(f.path) ? sets : []) {
      for (const n of s.needles) {
        if (n === s.title && base === "THIRD-PARTY-NOTICES.txt") continue;
        let hit = null;
        if (!forms.has(n)) forms.set(n, needleForms(n));
        for (const form of forms.get(n)) {
          for (const t of texts) {
            const i = t.indexOf(form);
            if (i >= 0) { hit = ctx(t, i, form.length); break; }
          }
          if (hit) break;
        }
        if (hit) add(f.path, "CISA indicator plaintext", hit);
      }
    }
    // 2. curated triggers
    for (const [name, re] of PATTERNS) {
      re.lastIndex = 0;
      const m = re.exec(text);
      if (m) add(f.path, name, ctx(text, m.index, m[0].length));
    }
    if (!binaries) continue;
    // base64 WebAssembly: exactly the pinned module, at most once
    const wasm = [...text.matchAll(WASM_RE)];
    const pinned = wasm.filter((m) => sha256(Buffer.from(m[0], "base64")) === wasmSha256);
    for (const m of wasm) if (!pinned.includes(m)) add(f.path, "base64 WebAssembly module (not the pinned kernel)", `sha256 ${sha256(Buffer.from(m[0], "base64"))}`);
    if (pinned.length > 1) add(f.path, "base64 WebAssembly module (pinned kernel more than once)", `${pinned.length} copies`);
    for (const m of text.matchAll(B64_RUN)) {
      if (pinned.some((p) => p.index === m.index && p[0] === m[0])) continue;
      add(f.path, `base64 run of ${MAX_B64_RUN}+ characters`, `${m[0].length} characters at ${m.index}: ${m[0].slice(0, 24)}...`);
    }
    if (/\.(m?js)$/.test(f.path)) info.push({ path: f.path, publicIpv4: [...text.matchAll(IPV4)].filter((m) => isPublic(m[0])).length });
  }
  return { findings, info };
}

/**
 * The forms a needle takes in a packaged file: as written; inside a string literal (backslashes
 * doubled, a quote escaped as each quote style needs, as JSON and esbuild write it); and with its
 * non-ASCII characters as \uXXXX escapes (either hex case). Sorted, without repeats.
 */
export function needleForms(n) {
  const out = new Set([n]);
  const bs = n.replace(/\\/g, "\\\\");
  const lit = [bs, bs.replace(/"/g, '\\"'), bs.replace(/'/g, "\\'"), bs.replace(/`/g, "\\`"), JSON.stringify(n).slice(1, -1)];
  const uesc = (x, up) => x.replace(/[^\x00-\x7f]/g, (c) => {
    const h = c.charCodeAt(0).toString(16).padStart(4, "0");
    return `\\u${up ? h.toUpperCase() : h}`;
  });
  for (const x of lit) { out.add(x); out.add(uesc(x, false)); out.add(uesc(x, true)); }
  return [...out].sort();
}

function isPublic(ip) {
  const [a, b] = ip.split(".").map(Number);
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19))
    || ip.startsWith("192.0.2.") || ip.startsWith("198.51.100.") || ip.startsWith("203.0.113."));
}

/** app-relative {path, text} of every file of a directory */
export function readAppDir(dir) {
  const out = [];
  const walk = (d) => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out.push({ path: relative(dir, p).split("\\").join("/"), text: readFileSync(p).toString("latin1") });
    }
  };
  walk(dir);
  return out;
}

/** files plus, for each gzip file, its decompressed member as "<path>!" (Defender unpacks gzip,
 * so the demo's .wpir.csv.gz and report .json.gz are scanned as their content) */
export function withGunzip(files) {
  const out = [];
  for (const f of files) {
    out.push(f);
    if (!f.path.endsWith(".gz")) continue;
    let data;
    try { data = gunzipSync(f.data || Buffer.from(f.text, "latin1")); } catch { continue; }
    out.push({ path: f.path + "!", text: data.toString("latin1"), data });
  }
  return out;
}

/** the repo profile: git-tracked files under these folders of the checkout (a Windows clone is
 * scanned by Defender as a whole, not only the .spl) */
export const REPO_ROOTS = Object.freeze(["webprint", "tests", "docs", "rules", "splunk/ui/src", "splunk/ui/test", "splunk/ui/tools",
  "splunk/ui/bench", "splunk/docker", "DESIGN.md", "README.md", "splunk/APPINSPECT.md", "splunk/DESIGN.md", "splunk/PARITY.md",
  "splunk/PERFORMANCE.md", "splunk/README.md"]);
export const REPO_TOP = join(here, "..", "..");

/** {path (repo-relative), text} of the tracked files under REPO_ROOTS */
export function readRepoFiles(top = REPO_TOP, roots = REPO_ROOTS) {
  const names = execFileSync("git", ["ls-files", "-z", "--", ...roots], { cwd: top, encoding: "utf8", maxBuffer: 1 << 26 })
    .split("\0").filter(Boolean).sort();
  return names.filter((n) => existsSync(join(top, n))).map((n) => ({ path: n, text: readFileSync(join(top, n)).toString("latin1") }));
}

/** {path, text, data} of the regular files of a .spl (paths without the top folder) */
export async function readSplFiles(file) {
  const { readSpl, APP } = await import(pathToFileURL(join(here, "package.mjs")).href);
  return readSpl(readFileSync(file)).filter((e) => e.type === "0")
    .map((e) => ({ path: e.path.startsWith(APP + "/") ? e.path.slice(APP.length + 1) : e.path, text: e.data.toString("latin1"), data: e.data }));
}

/** ClamAV on the files (written to a temp folder): {ran, infected, output} */
export function clamav(files) {
  const which = spawnSync("sh", ["-c", "command -v clamscan"], { encoding: "utf8" });
  if (which.status !== 0) return { ran: false, infected: 0, output: "clamscan not on PATH" };
  const dir = mkdtempSync(join(tmpdir(), "wp-avscan-"));
  try {
    for (const f of files) {
      const p = join(dir, ...f.path.split("/"));
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, f.data || Buffer.from(f.text, "latin1"));
    }
    const r = spawnSync("clamscan", ["-r", "--no-summary", "--infected", "--heuristic-alerts=yes", "--detect-pua=yes", dir], { encoding: "utf8" });
    const lines = (r.stdout || "").split("\n").filter((l) => /FOUND$/.test(l)).map((l) => l.replace(dir + "/", ""));
    // exit 0 clean, 1 found, 2 error (e.g. no signature database)
    return { ran: r.status === 0 || r.status === 1, infected: lines.length, output: r.status === 2 ? (r.stderr || "").trim().split("\n").pop() : lines.join("\n") };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

export function report({ findings, info }, log = console.log) {
  for (const i of info) log(`  ${i.path}: ${i.publicIpv4} public-looking IPv4 literal(s) (reviewed ranges; strayIpsCisa checks them)`);
  for (const f of findings) log(`  FAIL ${f.path}: ${f.check}: ${f.detail}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const argv = process.argv.slice(2);
  const repo = argv.includes("--repo"), demo = argv.includes("--demo");
  const target = repo ? `${REPO_TOP} (repo profile: ${REPO_ROOTS.join(", ")})`
    : demo ? join(REPO_TOP, "docs", "demo")
    : argv.find((a) => !a.startsWith("--")) || join(here, "..", "app", "webprint");
  const files = repo ? withGunzip(readRepoFiles())
    : demo ? withGunzip(readAppDir(target))
    : target.endsWith(".spl") ? await readSplFiles(target) : readAppDir(target);
  const res = avScan(files, repo ? { cisa: false, binaries: false } : demo ? { cisa: (p) => !p.startsWith("data/") } : {});
  console.log(`av_scan ${target}: ${files.length} files`);
  report(res);
  let bad = res.findings.length;
  if (!argv.includes("--no-clamav")) {
    const c = clamav(files);
    if (!c.ran) console.log(`  clamav: skipped (${c.output})`);
    else { console.log(`  clamav: ${c.infected} detection(s)${c.output ? "\n" + c.output : ""}`); bad += c.infected; }
  }
  console.log(bad ? `av_scan: FAIL (${bad})` : "av_scan: PASS");
  process.exit(bad ? 1 : 0);
}
