// THIRD-PARTY-NOTICES.txt from esbuild metafiles (fortiprint's generator): every bundled npm
// package's licence (or the upstream licence kept in licenses/<name>.LICENSE.txt when the package
// ships none), its NOTICE file, extra attributions in licenses/<name>.NOTICE.txt, and the licence
// comments esbuild found inside the bundled code (<outfile>.LEGAL.txt, deleted afterwards).
import { readFileSync, existsSync, readdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";

/** npm package names (and their folders) that ended up in the bundles. */
export function bundledPackages(metafiles, root) {
  const used = new Map();
  for (const m of metafiles) {
    for (const input of Object.keys(m.inputs)) {
      const hit = input.match(/node_modules\/((?:@[^/]+\/)?[^/]+)\//);
      if (hit) used.set(hit[1], resolve(root, input.slice(0, input.indexOf(hit[1]) + hit[1].length)));
    }
  }
  return new Map([...used.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)));
}

function repoUrl(r) {
  const u = typeof r === "string" ? r : r?.url || "";
  if (/^[\w.-]+\/[\w.-]+$/.test(u)) return `https://github.com/${u}`;
  return u.replace(/^github:/, "https://github.com/").replace(/^git\+/, "").replace(/^git:\/\//, "https://").replace(/\.git$/, "");
}

export function buildNotices({ title, used, licensesDir, legalFiles = [], data = [] }) {
  const out = [title, "Each is redistributed under its own licence, reproduced below.", ""];
  // third-party data the bundles carry (licenses/<name>.txt, e.g. the CISA rule's indicators)
  for (const name of data) {
    out.push("=".repeat(78), `Third-party data: ${name}`, "-".repeat(78), readFileSync(join(licensesDir, `${name}.txt`), "utf8").trim(), "");
  }
  for (const [name, dir] of used) {
    const p = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
    const files = readdirSync(dir);
    const lic = files.find((f) => /^(licen[cs]e|copying)(\.|$)/i.test(f));
    const fallback = join(licensesDir, `${name}.LICENSE.txt`);
    let text, from = "";
    if (lic) text = readFileSync(join(dir, lic), "utf8").trim();
    else if (existsSync(fallback)) { text = readFileSync(fallback, "utf8").trim(); from = "The npm package ships no licence file; this is the upstream project's licence."; }
    else throw new Error(`${name} ships no licence file: add its upstream licence as licenses/${name}.LICENSE.txt`);
    const declared = p.license || "unspecified";
    const actual = /Apache License\s+Version 2\.0/i.test(text) ? "Apache-2.0" : null;
    const label = actual && actual !== declared ? `${actual} (the licence file; package.json declares ${declared})` : declared;
    out.push("=".repeat(78), `${name} ${p.version}  -  ${label}`, p.homepage || repoUrl(p.repository), "-".repeat(78));
    if (from) out.push(from, "");
    out.push(text, "");
    const notice = files.find((f) => /^notice(\.|$)/i.test(f));
    if (notice) out.push("-".repeat(78), `${name} ${notice}`, "-".repeat(78), readFileSync(join(dir, notice), "utf8").trim(), "");
    const extra = join(licensesDir, `${name}.NOTICE.txt`);
    if (existsSync(extra)) out.push("-".repeat(78), `${name} source headers`, "-".repeat(78), readFileSync(extra, "utf8").trim(), "");
    if (existsSync(join(dir, "licenses"))) {
      for (const x of readdirSync(join(dir, "licenses")).sort()) out.push("-".repeat(78), `${name} licenses/${x}`, "-".repeat(78), readFileSync(join(dir, "licenses", x), "utf8").trim(), "");
    }
  }
  const legal = new Set();
  for (const path of legalFiles) {
    if (!existsSync(path)) continue;
    const text = readFileSync(path, "utf8").replace(/^\s*Bundled license information:\s*/, "");
    for (const entry of text.split(/\n(?=\S[^\n]*:\n)/)) if (entry.trim()) legal.add(entry.trim());
    rmSync(path);
  }
  if (legal.size) out.push("=".repeat(78), "Licence comments found in the bundled code", "-".repeat(78), [...legal].join("\n\n"), "");
  // ASCII only (Splunk serves text files without a charset)
  return out.join("\n").replace(/[^\x09\x0a\x0d\x20-\x7e]/g, (c) => ({ "\u2013": "-", "\u2014": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u00a9": "(c)" }[c] || "?")) + "\n";
}
