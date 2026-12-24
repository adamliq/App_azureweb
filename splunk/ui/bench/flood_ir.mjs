// A flood fixture for T-MEM (test/memory.test.mjs, splunk/PERFORMANCE.md "Memory guard", O5 and
// O6'): the demo IR (docs/demo/data) with N extra live sessions, one per address of 10.64.0.0/10,
// that all send the same requests. They are novel against the baseline, so they are flagged and
// left unassigned by the archetypes: the emerging pass links every pair of them (O(N^2) pairs)
// and the report keeps only the riskiest report_max_anomalies of them.
//   node bench/flood_ir.mjs OUT_DIR [N=3000] [--max-anomalies K]
// OUT_DIR gets baseline.wpir.csv.gz, baseline_extras.wpir.csv.gz, live.wpir.csv.gz,
// live_extras.wpir.csv.gz and config.json (the input of bench/mem_fit.mjs). Deterministic.
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEMO = path.join(HERE, "..", "..", "..", "docs", "demo", "data");
const argv = process.argv.slice(2);
const out = argv[0];
if (!out) { console.error("usage: flood_ir.mjs OUT_DIR [N] [--max-anomalies K]"); process.exit(2); }
const N = Number(argv[1]) > 0 ? Number(argv[1]) : 3000;
const mi = argv.indexOf("--max-anomalies");
const maxAnom = mi >= 0 ? Number(argv[mi + 1]) : null;
fs.mkdirSync(out, { recursive: true });
for (const f of ["baseline.wpir.csv.gz", "baseline_extras.wpir.csv.gz", "live_extras.wpir.csv.gz"]) fs.copyFileSync(path.join(DEMO, f), path.join(out, f));
const cfg = JSON.parse(fs.readFileSync(path.join(DEMO, "config.json"), "utf8"));
if (maxAnom !== null) cfg.report_max_anomalies = maxAnom;
fs.writeFileSync(path.join(out, "config.json"), JSON.stringify(cfg, null, 1) + "\n");

const lines = zlib.gunzipSync(fs.readFileSync(path.join(DEMO, "live.wpir.csv.gz"))).toString("utf8").split("\n");
const end = lines.findIndex((l) => l.startsWith("~end,"));
const tmpl = lines.find((l) => l.startsWith("afd,")).split(",");
// afd cells (row[k] is slot f(k-1), ir_schema.json): 1 time, 3 tracking ref, 4 method, 6 uri, 10 user agent,
// 11 client, 12 socket, 17/18 status, 23 origin url
const PATHS = ["/wp-login.php", "/xmlrpc.php", "/.env", "/admin/config.php", "/phpmyadmin/index.php", "/.git/config"];
const flood = [];
const t0 = Date.UTC(2026, 11, 14, 3, 0, 0);
for (let i = 0; i < N; i++) {
  const ip = `10.${64 + ((i >> 16) & 63)}.${(i >> 8) & 255}.${i & 255}`;
  const at = t0 + (i % 600) * 60_000;
  PATHS.forEach((p, k) => {
    const r = tmpl.slice();
    r[1] = new Date(at + k * 2_000).toISOString().replace(/\.\d{3}Z$/, ".0000000Z");
    r[3] = `flood${String(i).padStart(6, "0")}${k}${"x".repeat(60)}`;
    r[4] = "GET";
    r[6] = `https://www.contoso-shop.test:443${p}`;
    r[10] = "FloodBot/1.0 (+scan)";
    r[11] = ip; r[12] = ip;
    r[17] = "404"; r[18] = "404";
    r[23] = `https://shop-web.azurewebsites.net:443${p}`;
    flood.push(r.join(","));
  });
}
const live = [...lines.slice(0, end), ...flood, ...lines.slice(end)].join("\n");
fs.writeFileSync(path.join(out, "live.wpir.csv.gz"), zlib.gzipSync(live, { level: 6 }));
console.log(JSON.stringify({ out, sessions: N, rows: flood.length }));
