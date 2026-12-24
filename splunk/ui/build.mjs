// Builds the browser bundles (DESIGN.md 15.1) into the Splunk app:
//   app/webprint/appserver/static/pages/webprint.js        page (IIFE; Splunk prepends an i18n preamble to .js)
//   app/webprint/appserver/static/pages/engine.host.mjs    workers: engine, pool, render (ESM; .mjs is served untouched)
//   app/webprint/appserver/static/pages/engine.worker.mjs  the three-line worker shell
// and app/webprint/THIRD-PARTY-NOTICES.txt from the packages that end up in them.
//
//   node build.mjs              the Splunk app
//   node build.mjs --demo       also the GitHub Pages demo (docs/demo/, docs/.nojekyll)
//   node build.mjs --harness    also test/browser/dist/ (the UI specs' page)
//   node build.mjs --dev        unminified, inline source maps (never packaged)
//
// The build fails on anything Splunk Cloud vetting or a strict CSP rejects (forbiddenIn below).
import * as esbuild from "esbuild";
import { readFileSync, writeFileSync, mkdirSync, existsSync, rmSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { bundledPackages, buildNotices } from "./tools/notices.mjs";
import { forbiddenIn, badWorkers } from "./tools/rules.mjs";
import { avScan } from "./tools/av_scan.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const splunkDir = join(here, "..");
const repo = join(splunkDir, "..");
const appDir = join(splunkDir, "app", "webprint");
const outDir = join(appDir, "appserver", "static", "pages");
const args = new Set(process.argv.slice(2));
const dev = args.has("--dev");

export function appVersion(conf = readFileSync(join(appDir, "default", "app.conf"), "utf8")) {
  const id = conf.split(/\[id\]/)[1] || "";
  const m = id.match(/^\s*version\s*=\s*(\S+)/m);
  if (!m) throw new Error("app.conf has no [id] version");
  return m[1];
}
const version = appVersion();

// graphology's ForceAtlas2 and noverlap ship helpers.createWorker, which builds a Worker from a
// blob: URL. webprint runs the synchronous layouts in its own render worker, so the helper is dead
// code: replace it with a stub, and fail the build if the library changes shape.
const noBlobWorkers = {
  name: "webprint-no-blob-workers",
  setup(b) {
    b.onLoad({ filter: /graphology-layout-(forceatlas2|noverlap)[\\/]helpers\.js$/ }, (a) => {
      const src = readFileSync(a.path, "utf8");
      const re = /exports\.createWorker = function createWorker\(fn\) \{[\s\S]*?\n\};/;
      if (!re.test(src)) throw new Error(`createWorker not found in ${a.path}; review the stub in build.mjs`);
      return { contents: src.replace(re, 'exports.createWorker = function createWorker() { throw new Error("worker layouts are not bundled"); };'), loader: "js" };
    });
  },
};

const common = {
  bundle: true,
  minify: !dev,
  sourcemap: dev ? "inline" : false,
  plugins: [noBlobWorkers],
  lineLimit: 500,
  target: ["chrome120", "edge120"],
  legalComments: dev ? "none" : "external",
  logLevel: "warning",
  metafile: true,
  charset: "ascii",                     // Splunk Web serves .js and .mjs without a charset
  define: { __WP_VERSION__: JSON.stringify(version), "process.env.NODE_ENV": JSON.stringify(dev ? "development" : "production") },
  loader: { ".css": "text", ".json": "json" },
  jsx: "automatic", jsxImportSource: "preact",
};
// the first line of both bundles: what the file is, for anyone (or any scanner) reading it. No URL.
const BANNER = {
  "webprint.js": `/* webprint ${version}: Splunk app UI bundle (webprint.js), built by splunk/ui/build.mjs. Detection data and UI code only; network calls only to relative same-origin paths (Splunk REST). */`,
  "engine.host.mjs": `/* webprint ${version}: Splunk app engine worker bundle (engine.host.mjs), built by splunk/ui/build.mjs. Detection data and engine code only; network calls only to relative same-origin paths (Splunk REST). */`,
};

export const WORKER_SHELL = '// webprint worker shell: one module for the engine, pool and render workers (role by name).\nimport { start } from "./engine.host.mjs";\nstart(self);\n';

async function bundleTo(dir) {
  mkdirSync(dir, { recursive: true });
  const builds = await Promise.all([
    esbuild.build({ ...common, entryPoints: [join(here, "src/ui/main.jsx")], outfile: join(dir, "webprint.js"), format: "iife", banner: { js: BANNER["webprint.js"] } }),
    esbuild.build({ ...common, entryPoints: [join(here, "src/render/entry.js")], outfile: join(dir, "engine.host.mjs"), format: "esm", banner: { js: BANNER["engine.host.mjs"] } }),
  ]);
  writeFileSync(join(dir, "engine.worker.mjs"), WORKER_SHELL);
  return builds;
}

const builds = await bundleTo(outDir);
const used = bundledPackages(builds.map((b) => b.metafile), here);
const notices = buildNotices({
  title: `webprint ${version} bundles the following third-party packages (from npm).`,
  used, licensesDir: join(here, "licenses"),
  legalFiles: ["webprint.js", "engine.host.mjs"].map((f) => join(outDir, `${f}.LEGAL.txt`)),
  // the compiled CISA rule tables in the engine bundle (src/engine/generated/cisa_<prefix>.json)
  data: readdirSync(join(here, "src", "engine", "generated")).filter((f) => /^cisa_c\d+\.json$/.test(f))
    .map((f) => `cisa-${f.slice(6, -5)}`),
});
writeFileSync(join(appDir, "THIRD-PARTY-NOTICES.txt"), notices);

let bad = 0;
for (const f of ["webprint.js", "engine.host.mjs", "engine.worker.mjs"]) {
  const text = readFileSync(join(outDir, f), "utf8");
  const longest = text.split("\n").reduce((m, l) => Math.max(m, l.length), 0);
  console.log(`${f.padEnd(18)} ${(Buffer.byteLength(text) / 1024).toFixed(0).padStart(6)} KiB  longest line ${longest}`);
  for (const h of forbiddenIn(text)) { console.error(`  FORBIDDEN in ${f}: ${h}`); bad++; }
  for (const w of badWorkers(text)) { console.error(`  worker not from engine.worker.mjs in ${f}: ${w}`); bad++; }
  if (/[^\x09\x0a\x0d\x20-\x7e]/.test(text)) { console.error(`  ${f} is not ASCII`); bad++; }
}
// the antivirus-trigger gate (tools/av_scan.mjs): no CISA plaintext, no curated trigger, after the minifier
const av = avScan(["webprint.js", "engine.host.mjs", "engine.worker.mjs"].map((f) => ({ path: `appserver/static/pages/${f}`, text: readFileSync(join(outDir, f), "latin1") })));
for (const f of av.findings) { console.error(`  AV TRIGGER in ${f.path}: ${f.check}: ${f.detail}`); bad++; }
if (bad && !dev) { console.error("build: forbidden patterns in the bundles"); process.exit(1); }
console.log(`bundled packages: ${[...used.keys()].join(", ")}`);
// the package list check_package compares with THIRD-PARTY-NOTICES.txt
mkdirSync(join(splunkDir, "dist"), { recursive: true });
writeFileSync(join(splunkDir, "dist", "bundle-packages.json"), JSON.stringify({ version, packages: [...used.keys()] }, null, 1) + "\n");

// ---- the GitHub Pages demo (DESIGN.md 19): the same bundles, the demo data from builder A
const DEMO_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'">
<title>webprint demo: Azure web-session fingerprinting in your browser</title>
<script src="demo-config.js"></script>
</head>
<body>
<noscript>The webprint demo needs JavaScript.</noscript>
<script src="webprint.js"></script>
</body>
</html>
`;
const DEMO_CONFIG = `// The demo reads static IR files of a synthetic estate (docs/demo/data/) and runs the engine here.
window.WEBPRINT_SOURCE = "demo";
window.WEBPRINT_DEMO_DATA = "data/";
`;
if (args.has("--demo")) {
  const demo = join(repo, "docs", "demo");
  await bundleTo(demo);
  for (const f of ["webprint.js", "engine.host.mjs"]) rmSync(join(demo, `${f}.LEGAL.txt`), { force: true });
  writeFileSync(join(demo, "index.html"), DEMO_HTML);
  writeFileSync(join(demo, "demo-config.js"), DEMO_CONFIG);
  writeFileSync(join(demo, "THIRD-PARTY-NOTICES.txt"), notices);
  writeFileSync(join(repo, "docs", ".nojekyll"), "");
  if (!existsSync(join(demo, "data", "manifest.json"))) console.warn("warning: docs/demo/data/ is missing; run python -m webprint.ir demo --out docs/demo/data");
  console.log(`demo written to ${demo}`);
}

// ---- the page the UI browser specs load (served from http://localhost by test/browser/server.cjs)
if (args.has("--harness")) {
  const dist = join(here, "test", "browser", "dist");
  await bundleTo(dist);
  for (const f of ["webprint.js", "engine.host.mjs"]) rmSync(join(dist, `${f}.LEGAL.txt`), { force: true });
  writeFileSync(join(dist, "index.html"), DEMO_HTML.replace('<script src="demo-config.js"></script>\n', '<script src="ui-config.js"></script>\n'));
  writeFileSync(join(dist, "ui-config.js"), "// UI spec page: demo data served from /docs/demo/data/ by the spec's server.\nwindow.WEBPRINT_SOURCE = new URLSearchParams(location.search).get(\"source\") || \"demo\";\nwindow.WEBPRINT_DEMO_DATA = \"/demo-data/\";\n");
  console.log(`harness written to ${dist}`);
}
