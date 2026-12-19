// Asset engagement memory per cell (DESIGN.md 27, splunk/PERFORMANCE.md "Asset engagement"):
// node --expose-gc bench/assets_memory.mjs [addresses=200000] [cellsPerAddress=2]
//
// Feeds N regular addresses (one ip: session each, `cellsPerAddress` resource ids, three edges
// with edge_rm, a WAF rule on the Front Door key) to an IpFold with and without the cells
// (Config.assets_enabled), and N thin-only addresses with and without T_RID; prints the
// retained heap per cell and per thin address, and build() with report.assets. The design gate
// is 300 B per cell (node, retained heap); measured 567 B, see splunk/PERFORMANCE.md "Asset engagement".
import * as IPS from "../src/engine/ipstats.js";
import { Config } from "../src/engine/config.js";

if (typeof global.gc !== "function") throw new Error("run with node --expose-gc");
const N = +(process.argv[2] || 200000);
const K = Math.max(1, Math.min(3, +(process.argv[3] || 2)));
const D0 = 1797206400;
const window = [D0, D0 + 86399];
const W = IPS.windowUnit(window);
const ipOf = (a, i) => `${a}.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
const heap = () => { global.gc(); global.gc(); return process.memoryUsage().heapUsed; };
const SUB = "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups";
const KEYS = [`afd|${SUB}/rg-edge/providers/microsoft.cdn/profiles/contoso-fd`,
  `apim|${SUB}/rg-api/providers/microsoft.apimanagement/service/contoso-apim`,
  `app|${SUB}/rg-web/providers/microsoft.web/sites/shop-web`].slice(0, K);

/** A fresh ip: session (new strings, as the parser makes them) */
function session(i) {
  const t = D0 + (i % 86000);
  const host = ["www.contoso.test", "api.contoso.test"][i % 2].slice(0);
  const rids = new Map();
  KEYS.forEach((k, j) => {
    const v = new Array(17).fill(0);
    v[0] = 3 - (j ? 1 : 0); v[2] = v[0]; v[5] = v[0]; v[13] = t; v[14] = t + 5;
    if (j === 0 && i % 4 === 0) { v[1] = 1; v[7] = 1; }
    rids.set(k, v);
  });
  const all = (1 << K) - 1;
  const edges = ["/", `/p${i % 97}`, "/login"].map((route, j) => ({ host: `${host}`, method: "GET", route, static: false,
    s2xx: 1, s3xx: 0, s4xx: 0, s5xx: 0, s0: 0, waf_blocked: 0, ok: 1, category: "afd", api: "" }));
  return { kind: "ip", entity: "ip:" + ipOf(10, i), start: t, end: t + 5, requests: 3, bytes_in: 10, bytes_out: 10,
    edges, edge_rm: [all, 1, all], rid_rules: i % 4 === 0 ? new Map([[KEYS[0], new Map([["SQLI/942100", 1]])]]) : new Map(),
    waf_actions: {}, first_block: i % 4 === 0 ? t + 1 : 0, ok_after_block: 0, stages: {}, ok_hosts: [host], hosts: { [host]: 3 },
    direct: {}, origins: [], distinct_routes: 3, forwarded: 0, xff: {}, asns: {}, countries: {}, resource_ids: rids,
    waf_then_success: [] };
}

function fold(cells) {
  const h0 = heap();
  const f = new IPS.IpFold(W, { cells });
  for (let i = 0; i < N; i++) f.add(session(i), i % 50 === 0 ? ["sqli_probe", 0.0, "high"] : null, false);
  return [f, heap() - h0];
}

function thins(rids) {
  const h0 = heap();
  const thin = new Map();
  for (let i = 0; i < N; i++) {
    const t = D0 + (i % 86000);
    IPS.thinAdd(thin, { addr: ipOf(11, i), entity: "ip:" + ipOf(11, i), start: t, last: t + 1, n: 1, joined: 0,
      bytes_in: 1, bytes_out: 1, nblk: i % 3 === 0 ? 1 : 0, fwd: 0,
      rids: rids ? new Map([[KEYS[0], [1, i % 3 === 0 ? 1 : 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, t, t, 0, 0]]]) : null });
  }
  return [thin, heap() - h0];
}

const [, offB] = fold(false);
global.gc();
const [fon, onB] = fold(true);
let ncells = 0;
for (const p of fon.accs.values()) for (const k of p.cells.keys()) if (k !== "\u0000") ncells++;
const [, thinOff] = thins(false);
const [thin, thinOn] = thins(true);
const lives = [], types = [];
for (let i = 0; i < N; i++) {
  lives.push({ kind: "ip", entity: "ip:" + ipOf(10, i), start: D0 + (i % 86000), requests: 3, maxsev: i % 50 === 0 ? 3 : 0, pat: null });
  types.push(i % 50 === 0 ? ["OUTLIER"] : []);
}
const hb = heap();
const t0 = Date.now();
const report = { sources: { waf: 1 }, anomalies: [] };
IPS.build({ fold: fon, lives, types, run: { thin: IPS.thinSorted(thin), signins: new Map() },
  state: { cfg: new Config(), profiles: { profiles: new Map() } }, report, window });
const ms = Date.now() - t0;
const ha = heap();
const a = report.assets;
console.log(JSON.stringify({ addresses: N, cells: ncells, cells_per_address: +(ncells / N).toFixed(2),
  bytes_per_regular_without_cells: Math.round(offB / N), bytes_per_regular_with_cells: Math.round(onB / N),
  bytes_per_cell: Math.round((onB - offB) / ncells),
  bytes_per_thin_without_rid: Math.round(thinOff / N), bytes_per_thin_with_rid: Math.round(thinOn / N),
  build_ms: ms, heap_before_build_mb: Math.round(hb / 1e6), heap_after_build_mb: Math.round(ha / 1e6),
  assets_bytes: JSON.stringify(a).length, assets_rows: a.rows.length, assets_cols: a.cols.data.length,
  assets_cells: a.cells.data.length }));
