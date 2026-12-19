// Raises the Splunk app version for a release (splunk/README.md "Releases").
//   node tools/bump_version.mjs            patch: 0.1.0 -> 0.1.1
//   node tools/bump_version.mjs minor      0.1.1 -> 0.2.0
//   node tools/bump_version.mjs 1.0.0      an explicit MAJOR.MINOR.PATCH, higher than the current one
// Writes the same version to app.conf [id] and [launcher], app.conf [install] build
// (major * 10000 + minor * 100 + patch, the rule package.mjs checks), package.json and
// package-lock.json. The engine version (webprint/__init__.py, written into every report) is
// separate and is not touched here.
import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ui = join(here, "..");
const appConf = join(ui, "..", "app", "webprint", "default", "app.conf");

export function nextVersion(cur, arg = "patch") {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(cur);
  if (!m) throw new Error(`current version "${cur}" is not MAJOR.MINOR.PATCH`);
  let [a, b, c] = m.slice(1).map(Number);
  if (arg === "patch") c += 1;
  else if (arg === "minor") { b += 1; c = 0; }
  else if (arg === "major") { a += 1; b = 0; c = 0; }
  else {
    const n = /^(\d+)\.(\d+)\.(\d+)$/.exec(arg);
    if (!n) throw new Error(`"${arg}" is not patch, minor, major or MAJOR.MINOR.PATCH`);
    const [x, y, z] = n.slice(1).map(Number);
    if (x * 1e6 + y * 1e3 + z <= a * 1e6 + b * 1e3 + c) throw new Error(`${arg} is not higher than ${cur}`);
    [a, b, c] = [x, y, z];
  }
  if (b > 99 || c > 99) throw new Error("minor and patch must stay below 100 (build = major*10000 + minor*100 + patch)");
  return { version: `${a}.${b}.${c}`, build: a * 10000 + b * 100 + c };
}

// Replaces `version = ...` inside [id] and [launcher], and `build = ...` inside [install].
export function setConf(text, version, build) {
  let sect = "";
  return text.split("\n").map((line) => {
    const s = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (s) { sect = s[1]; return line; }
    if ((sect === "id" || sect === "launcher") && /^\s*version\s*=/.test(line)) return `version = ${version}`;
    if (sect === "install" && /^\s*build\s*=/.test(line)) return `build = ${build}`;
    return line;
  }).join("\n");
}

function main() {
  const pkgPath = join(ui, "package.json"), lockPath = join(ui, "package-lock.json");
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  const { version, build } = nextVersion(pkg.version, process.argv[2] ?? "patch");
  pkg.version = version;
  writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
  const lock = JSON.parse(readFileSync(lockPath, "utf8"));
  lock.version = version;
  if (lock.packages?.[""]) lock.packages[""].version = version;
  writeFileSync(lockPath, JSON.stringify(lock, null, 2) + "\n");
  writeFileSync(appConf, setConf(readFileSync(appConf, "utf8"), version, build));
  console.log(`webprint app ${version} (build ${build})`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
