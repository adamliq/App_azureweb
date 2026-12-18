// Threat IPs fold memory per distinct client address (splunk/PERFORMANCE.md, "Threat IPs ...
// high-cardinality input"). node --expose-gc bench/ips_memory.mjs [addresses=200000]
//
// Feeds N regular addresses (one minimal ip: session each) to IpFold, N thin-only addresses to
// thinAdd, then runs build(); prints the retained heap per address and the heap after build.
import * as IPS from "../src/engine/ipstats.js";
import { Config } from "../src/engine/config.js";

if (typeof global.gc !== "function") throw new Error("run with node --expose-gc");
const N = +(process.argv[2] || 200000);
const D0 = 1797206400;
const window = [D0, D0 + 86399];
const W = IPS.windowUnit(window);
const ipOf = (a, i) => `${a}.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
const heap = () => { global.gc(); return process.memoryUsage().heapUsed; };

const lives = [], types = [];
for (let i = 0; i < N; i++) {
  const t = D0 + (i % 86000);
  lives.push({ kind: "ip", entity: "ip:" + ipOf(10, i), start: t, requests: 3, maxsev: 0, pat: null });
  types.push([]);
}
const h0 = heap();
const fold = new IPS.IpFold(W);
for (let i = 0; i < N; i++) {
  const t = D0 + (i % 86000);
  fold.add({ kind: "ip", entity: "ip:" + ipOf(10, i), start: t, end: t + 5, requests: 3, bytes_in: 10, bytes_out: 10,
    edges: [{ s2xx: 3, s3xx: 0, s4xx: 0, s5xx: 0, s0: 0, waf_blocked: 0, ok: 3, host: "www.x", category: "afd", api: "" }],
    waf_actions: {}, first_block: 0, ok_after_block: 0, stages: {}, ok_hosts: ["www.x"], hosts: { "www.x": 3 },
    direct: {}, origins: ["o"], distinct_routes: 2, forwarded: 0, xff: {}, asns: {}, countries: {},
    resource_ids: { "afd|/subscriptions/x/resourcegroups/y/providers/microsoft.cdn/profiles/z": [3, 0] } }, null, false);
}
const h1 = heap();
const thin = new Map();
for (let i = 0; i < N; i++) {
  const t = D0 + (i % 86000);
  IPS.thinAdd(thin, { addr: ipOf(11, i), entity: "ip:" + ipOf(11, i), start: t, last: t + 1, n: 1, joined: 0,
    bytes_in: 1, bytes_out: 1, nblk: 0, fwd: 0 });
}
const h2 = heap();
const t0 = Date.now();
const ips = IPS.build({ fold, lives, types, run: { thin: IPS.thinSorted(thin), signins: new Map() },
  state: { cfg: new Config(), profiles: { profiles: new Map() } }, report: { sources: {}, anomalies: [] }, window });
const ms = Date.now() - t0;
const h3 = heap();
console.log(JSON.stringify({ addresses: N, bytes_per_regular: Math.round((h1 - h0) / N), bytes_per_thin: Math.round((h2 - h1) / N),
  build_ms: ms, heap_before_build_mb: Math.round(h2 / 1e6), heap_after_build_mb: Math.round(h3 / 1e6),
  rows_kept: ips.rows_kept, rows_total: ips.rows_total, thin_ips: ips.totals.thin_ips }));
