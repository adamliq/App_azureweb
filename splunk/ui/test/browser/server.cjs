// Tiny static server for the browser tests and the benchmark (http://localhost is a secure
// context, so WebGPU, OPFS and Web Locks work). Serves splunk/ui/ (src/ unbundled, test/browser/
// harness, and dist builds), with optional extra response headers (a CSP, for the ladder spec).
"use strict";
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".mjs": "text/javascript", ".json": "application/json",
  ".css": "text/css", ".wgsl": "text/plain", ".csv": "text/csv", ".gz": "application/gzip", ".png": "image/png", ".svg": "image/svg+xml" };

// routes(req, res, url, body) → true when it answered (a spec's mock splunkd, memory.spec.cjs)
function serve({ port = 0, headers = {}, root = ROOT, extraRoots = {}, routes = null } = {}) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    if (routes) {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        if (!routes(req, res, url, Buffer.concat(chunks).toString("utf8"))) serveFile(req, res, url);
      });
      return;
    }
    serveFile(req, res, url);
  });
  const serveFile = (req, res, url) => {
    let rel = decodeURIComponent(url.pathname);
    let base = root;
    for (const [prefix, dir] of Object.entries(extraRoots)) {
      if (rel.startsWith(prefix)) { base = dir; rel = rel.slice(prefix.length - 1); break; }
    }
    const file = path.normalize(path.join(base, rel));
    if (!file.startsWith(base)) { res.writeHead(403).end(); return; }
    fs.stat(file, (err, st) => {
      if (err || !st.isFile()) { res.writeHead(404, { "content-type": "text/plain" }).end("not found"); return; }
      res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream", "cache-control": "no-store", ...headers });
      fs.createReadStream(file).pipe(res);
    });
  };
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve({ server, port: server.address().port, url: `http://localhost:${server.address().port}`, close: () => new Promise((r) => server.close(r)) })));
}

module.exports = { serve, ROOT };

if (require.main === module) {
  const port = Number(process.argv[2] || 8765);
  serve({ port }).then((s) => console.log(`serving ${ROOT} at ${s.url}/test/browser/harness.html`));
}
