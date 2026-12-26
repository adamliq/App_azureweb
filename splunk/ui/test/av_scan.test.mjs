// tools/av_scan.mjs, the antivirus-trigger gate (splunk/APPINSPECT.md "AV / Defender hygiene").
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { avScan, loadTables, stripCisaStanzas, WASM_SHA256, PATTERNS, cisaStrings, withGunzip, readRepoFiles, REPO_ROOTS } from "../tools/av_scan.mjs";
import { gzipSync } from "node:zlib";
import { r18 } from "../src/engine/r18.js";
import { KERNELS_B64 } from "../src/wasm/kernels.gen.js";
import { createHash } from "node:crypto";

const here = dirname(fileURLToPath(import.meta.url));
const GEN = join(here, "..", "src", "engine", "generated");
const TABLES = loadTables(GEN);
const ENCODED = readFileSync(join(GEN, "cisa_c261455.json"), "utf8");
const scan = (path, text) => avScan([{ path, text }], { tables: TABLES }).findings;
const checks = (path, text) => scan(path, text).map((f) => f.check);
// trigger strings are built from encoded pieces so this test file is not a trigger file itself
const T = (s) => r18(s);

test("the pinned WebAssembly module is the one kernels.gen.js carries", () => {
  assert.equal(createHash("sha256").update(Buffer.from(KERNELS_B64, "base64")).digest("hex"), WASM_SHA256);
});

test("CISA plaintext fails; the encoded table passes", () => {
  const t = TABLES[0];
  const ind = t.indicators.find((i) => i.mode === "ipv4");
  assert.deepEqual(checks("appserver/static/pages/x.js", `var a = ${JSON.stringify(ind.value)};`), ["CISA indicator plaintext"]);
  const word = t.indicators.find((i) => /^[a-z0-9._-]{8,}$/i.test(i.value) && i.mode !== "ipv4");
  assert.ok(checks("README.md", `see ${word.value} here`).includes("CISA indicator plaintext"));
  assert.deepEqual(scan("appserver/static/pages/x.js", `var T = ${ENCODED};`), []);
  // esbuild continuations are joined first
  const v = ind.value;
  assert.ok(checks("x.js", `"${v.slice(0, 3)}\\\n${v.slice(3)}"`).includes("CISA indicator plaintext"));
});

test("CISA plaintext in every encoding a packaged file can carry: UTF-8, string literals, \\u escapes, a trailing backslash", () => {
  const all = TABLES.flatMap((t) => cisaStrings(t).needles);
  const latin1 = (v) => Buffer.from(v, "utf8").toString("latin1");          // as readAppDir reads a file
  const asc = (v) => v.replace(/[^\x00-\x7f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`);
  const wide = all.filter((n) => /[^\x00-\x7f]/.test(n));
  const slash = all.filter((n) => n.includes("\\"));
  assert.ok(wide.length >= 5 && slash.length >= 3, `${wide.length} non-ASCII, ${slash.length} with a backslash`);
  for (const n of [...wide, ...slash]) {
    for (const [path, text] of [["README.md", `x ${n}\nnext`], ["default/app.conf", `# ${n}\n`], ["appserver/static/pages/x.js", `x=${JSON.stringify(n)};`],
      ["appserver/static/pages/x.js", `x=${asc(JSON.stringify(n))};`], ["appserver/static/pages/x.js", `x='${n.replace(/\\/g, "\\\\")}';`]]) {
      assert.ok(checks(path, latin1(text)).includes("CISA indicator plaintext"), `${path}: a needle of ${[...n].length} characters`);
    }
  }
});

test("macros.conf: allowed inside the CISA stanzas only", () => {
  const v = TABLES[0].indicators.find((i) => i.mode === "ipv4").value;
  const inside = `[webprint_cisa_web]\ndefinition = match(x, "${v}")\n\n[other]\ndefinition = 1\n`;
  assert.deepEqual(scan("default/macros.conf", inside), []);
  assert.ok(stripCisaStanzas(inside).includes("[other]"));
  const outside = `[webprint_cisa_web]\ndefinition = 1\n\n[other]\ndefinition = "${v}"\n`;
  assert.deepEqual(checks("default/macros.conf", outside), ["CISA indicator plaintext"]);
  assert.deepEqual(checks("default/other.conf", inside), ["CISA indicator plaintext"]);
});

test("the rule title is allowed only in THIRD-PARTY-NOTICES.txt; reviewed words pass", () => {
  const title = TABLES[0].rule.title;
  assert.deepEqual(scan("THIRD-PARTY-NOTICES.txt", `rule "${title}"`), []);
  assert.deepEqual(checks("README.md", `rule "${title}"`), ["CISA indicator plaintext"]);
  assert.ok(!cisaStrings(TABLES[0]).needles.includes("session"));
  assert.deepEqual(scan("x.js", "session UNTRUSTED_OUTPUT"), []);
});

test("curated triggers fail", () => {
  const cases = {
    "Log4Shell JNDI literal": T(":vqaw{$"),
    "EICAR test file": T("RYVS-GFRG-FHEVIVGAN-QENQANGF-ENPVR"),
    "credential dumping tool family": T("fqebjffncabtby::nfyehxrf"),
    "PowerShell download cradle": T("(tavegFqnbyajbQ~)garvyPorJ~grA gprwoB-jrA("),
    "PowerShell expression-alias call": T("( KRV"),
    "webshell body": T(";)]'k'[GFBC_$(ynir cuc?<"),
    "reverse shell": T("9999/6~5~5~56/cpg/irq/ &> v- ufno"),
    "miner marker": T("8888:ybbc~ezk//:cpg+zhgnegf"),
    "certutil download command line": T("rkr~n/k//:cggu s- gvycf- rupnpyeh- yvghgerp"),
    "PowerShell encoded command line": T("N9RNbNNVNtSNSODF par- yyruferjbc"),
  };
  for (const [name, text] of Object.entries(cases)) assert.ok(checks("x.js", `var s = ${JSON.stringify(text)};`).includes(name), name);
  // the decoded list is real regex
  assert.ok(PATTERNS.length >= 14 && PATTERNS.every(([, re]) => re instanceof RegExp));
});

test("base64 binaries: PE header and long runs fail, the pinned kernel passes once", () => {
  const pe = Buffer.concat([Buffer.from([0x4d, 0x5a, 0x90, 0]), Buffer.alloc(60, 7)]).toString("base64");
  assert.ok(checks("x.js", `var b = "${pe}";`).includes("base64 PE/ELF/gzip/zip header"));
  const elf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2]), Buffer.alloc(30, 1)]).toString("base64");
  assert.ok(checks("x.js", `"${elf}"`).includes("base64 PE/ELF/gzip/zip header"));
  const long = Buffer.alloc(900, 3).toString("base64");
  assert.ok(checks("x.js", `"${long}"`).includes("base64 run of 1000+ characters"));
  assert.deepEqual(scan("engine.host.mjs", `var K = "${KERNELS_B64}";`), []);
  // split by esbuild's lineLimit, still the pinned module
  assert.deepEqual(scan("engine.host.mjs", `var K = "${KERNELS_B64.slice(0, 400)}\\\n${KERNELS_B64.slice(400)}";`), []);
  assert.ok(checks("x.js", `"${KERNELS_B64}" "${KERNELS_B64}"`).some((c) => /more than once/.test(c)));
  const other = Buffer.concat([Buffer.from(KERNELS_B64, "base64"), Buffer.from([0])]).toString("base64");
  assert.ok(checks("x.js", `"${other}"`).some((c) => /not the pinned kernel/.test(c)));
});

test("ordinary detection vocabulary passes", () => {
  assert.deepEqual(scan("x.js", 'const SHELL = new Set(["powershell.exe","cmd.exe","pwsh.exe"]); const UA = /sqlmap|nuclei|curl/i; const J = /\\$\\{jndi:/;'), []);
});

test("DDE / CSV formula payloads fail; the harmless formulas the allow-list tests use pass", () => {
  const name = "DDE / CSV formula payload";
  const bad = [T("5N!'pynp P/ '|qzp="), T("rkr~qzp\\78zrgflf\\fjbqavj\\:p BGHNRQQ"), T("6N!'pynp p/ rkr~qzp\\~~'|YRPKRFZ="),
    T("5N!'pynp P/ '|qzp*)6+6(ZHF@"), T(")\"k//:cggu\"(RPVIERFORJ=")];
  for (const p of bad) {
    assert.ok(checks("tests/fixtures/allowlist/x.csv", `ip,note\r\n192.0.2.1,${p}\r\n`).includes(name), p);
    assert.ok(checks("x.js", `var s = ${JSON.stringify(p)};`).includes(name), p);
  }
  // the escape set of the CSV writers, the benign test formulas and a minified function name
  for (const ok of ['AA="=+-@\\t\\r"', '"=HYPERLINK(\\"x\\")"', "'=SUM(A1)", "function dde(e){return e}", "a = b | 'c' ! d"]) {
    assert.ok(!checks("x.js", ok).includes(name), ok);
  }
});

test("profiles: gzip members are scanned as their content; repo profile skips CISA and binary checks", () => {
  const payload = T("5N!'pynp P/ '|qzp=");
  const gz = gzipSync(Buffer.from(`ip,note\n192.0.2.1,${payload}\n`));
  const files = withGunzip([{ path: "data/x.wpir.csv.gz", text: gz.toString("latin1"), data: gz }]);
  assert.deepEqual(files.map((f) => f.path), ["data/x.wpir.csv.gz", "data/x.wpir.csv.gz!"]);
  assert.deepEqual(avScan(files, { tables: TABLES }).findings.map((f) => [f.path, f.check]), [["data/x.wpir.csv.gz!", "DDE / CSV formula payload"]]);
  // the CISA check by path (the demo profile: the bundles yes, the report data no) and off
  const v = TABLES[0].indicators.find((i) => i.mode === "ipv4").value;
  const two = [{ path: "webprint.js", text: `"${v}"` }, { path: "data/report.json", text: `"${v}"` }];
  assert.deepEqual(avScan(two, { tables: TABLES, cisa: (p) => !p.startsWith("data/") }).findings.map((f) => f.path), ["webprint.js"]);
  assert.deepEqual(avScan(two, { tables: TABLES, cisa: false }).findings, []);
  assert.deepEqual(avScan([{ path: "f.json", text: `"${Buffer.alloc(900, 3).toString("base64")}"` }], { tables: TABLES, binaries: false }).findings, []);
});

test("the repo profile: no curated trigger in the tracked engine, tests and docs", () => {
  let files;
  try { files = withGunzip(readRepoFiles()); } catch { return; }   // not a git checkout
  if (!files.length) return;
  assert.ok(REPO_ROOTS.includes("webprint") && files.some((f) => f.path === "webprint/synth.py"));
  const res = avScan(files, { cisa: false, binaries: false });
  assert.deepEqual(res.findings, []);
});
