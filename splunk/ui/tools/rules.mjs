// Script rules shared by build.mjs (fails the build) and tools/check_package.mjs (fails the
// package): DESIGN.md 15.1 and 15.3.

/** esbuild's lineLimit breaks long string literals with backslash-newline; undo that first. */
export const joinContinuations = (text) => text.replace(/\\\r?\n/g, "");

/** [name, regex] of patterns no shipped script may contain. */
export const FORBIDDEN = [
  ["eval()", /(?<![\w$.])eval\s*\(/g],
  ["new Function", /\bnew\s+Function\s*\(/g],
  ["Function(string)", /(?<![\w$.])Function\s*\(\s*["'`]/g],
  ["string timer", /\bset(?:Timeout|Interval)\s*\(\s*["'`]/g],
  ["document.write", /\bdocument\.write(?:ln)?\s*\(/g],
  ["blob: URL literal", /["'`]blob:/g],
  ["data: script", /data:(?:text|application)\/(?:java|ecma)script/g],
  ["importScripts", /\bimportScripts\s*\(/g],
  ["instantiateStreaming", /\binstantiateStreaming\b/g],
  ["compileStreaming", /\bcompileStreaming\b/g],
  ["remote import()", /\bimport\s*\(\s*["'`](?:https?:)?\/\//g],
  ["external fetch", /\b(?:fetch|open|sendBeacon|WebSocket|EventSource|Worker|SharedWorker)\s*\(\s*["'`](?:https?|wss?):\/\//g],
  ["SharedWorker", /\bnew\s+SharedWorker\s*\(/g],
  ["service worker", /\bserviceWorker\s*\.\s*register\s*\(/g],
  ["object URL as code", /new\s+Worker\s*\(\s*URL\.createObjectURL|import\s*\(\s*URL\.createObjectURL|\.src\s*=\s*URL\.createObjectURL\([^)]*(?:javascript|ecmascript)/g],
];

/** Offending matches of FORBIDDEN in a script, with some context. */
export function forbiddenIn(text) {
  text = joinContinuations(text);
  const hits = [];
  for (const [name, re] of FORBIDDEN) {
    re.lastIndex = 0;
    const m = re.exec(text);
    if (m) hits.push(`${name}: ...${text.slice(Math.max(0, m.index - 40), m.index + m[0].length + 40).replace(/\s+/g, " ")}...`);
  }
  return hits;
}

/** Every `new Worker(` must be the app's own module worker: new Worker(`${base}engine.worker.mjs`, {type: "module", ...}). */
export function badWorkers(text) {
  text = joinContinuations(text);
  const bad = [];
  const re = /\bnew\s+Worker\s*\(/g;
  let m;
  while ((m = re.exec(text))) {
    const tail = text.slice(m.index, m.index + 160);
    if (!/^new\s+Worker\s*\(\s*`\$\{[^}]{1,40}\}engine\.worker\.mjs`\s*,\s*\{\s*type\s*:\s*["']module["']/.test(tail)) bad.push(tail.replace(/\s+/g, " ").slice(0, 120));
  }
  return bad;
}

/** Host names in http(s)/ws(s) URLs; the harmless ones are XML namespaces and a shader comment. */
export const HARMLESS_HOSTS = new Set(["www.w3.org", "iquilezles.org",
  // JWT claim-type URIs that the Entra extras parser reads as keys (identifiers, never fetched).
  "schemas.microsoft.com", "schemas.xmlsoap.org",
  // the Threat IPs "Open in Azure portal" link (engine/azres.js portalUrl): an anchor the analyst
  // clicks (rel=noopener, new tab), never fetched by the app
  "portal.azure.com"]);
export function urlHosts(text) {
  const hosts = new Set();
  for (const m of text.matchAll(/(?:https?|wss?):\/\/([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g)) hosts.add(m[1]);
  return hosts;
}

/** Public ranges that are Python config defaults, copied unchanged into the engine bundle and
 *  reviewed in APPINSPECT.md: search-engine crawler ranges (DEFAULT_GOOD_BOT_CIDRS) and the Azure
 *  Front Door backend range (DEFAULT_AFD_BACKEND). They classify traffic; nothing connects to them. */
export const REVIEWED_CONFIG_RANGES = ["66.249.64.0/19", "157.55.39.0/24", "207.46.13.0/24", "40.77.167.0/24", "147.243.0.0/16"];
const ipNum = (s) => s.split(".").reduce((a, o) => a * 256 + Number(o), 0);
/** Ranges an IP literal may come from: documentation (RFC 5737), loopback, private and reserved
 *  ranges (classifier defaults, never hosts), and the reviewed config defaults (APPINSPECT.md). */
export const ALLOWED_IP_RANGES = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
  "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
  ...REVIEWED_CONFIG_RANGES];
export function ipInRanges(ip, ranges = ALLOWED_IP_RANGES) {
  const n = ipNum(ip);
  return ranges.some((c) => {
    const [base, len] = c.split("/");
    const size = 2 ** (32 - Number(len));
    return Math.floor(n / size) === Math.floor(ipNum(base) / size);
  });
}
/** IPv4 literals in text that fall outside the allowed ranges. */
export function strayIps(text, ranges = ALLOWED_IP_RANGES) {
  const out = new Set();
  for (const m of text.matchAll(/(?<![\w.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\w.])/g)) {
    if (!ipInRanges(m[1], ranges)) out.add(m[1]);
  }
  return [...out].sort();
}
