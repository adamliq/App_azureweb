// Graph-page filtering (splunk/DESIGN.md 13.5): ReportModel.graph({filter}) and graphFacets, the
// pure graphfilter.js (propagation, kind toggles, neighbours, isolated, search, the table rows)
// and the #graph?... hash parser.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

import { ReportModel, rowPasses, graphPasses, clampNodes, VIEW_CAPS } from "../src/ui/model/report.js";
import { buildIndex, sessionMask, visible, search, statusText, normFilter, activeCount, shownDegree, nodeRows, linkRows,
  parseGraphParams, graphParams, validScopeId, clampTime, canvasLabel, PRESETS, G_KINDS } from "../src/ui/model/graphfilter.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DEMO = join(HERE, "..", "..", "..", "docs", "demo", "data", "report.py.json.gz");
const HAVE_DEMO = existsSync(DEMO);
let demo;
const D = () => (demo ||= new ReportModel(JSON.parse(gunzipSync(readFileSync(DEMO)).toString("utf8")), { runId: "demo" }));

/** A small report: two clients, four sessions (three flagged), routes on two hosts, a campaign and a cluster. */
function tiny() {
  const an = (sid, entity, { risk = 50, verdict = "suspicious", types = ["PATTERN"], campaign = null, cluster = null, edges = [], start = 1000, outcome = "attempted", tier = "medium", signals = [] } = {}) => ({
    session_id: sid, entity, kind: entity.split(":")[0], display: entity, start, end: start + 60, requests: 10, types,
    analysis: { risk_score: risk, verdict }, campaign: campaign ? { id: campaign } : null, cluster: cluster ? { id: cluster } : null,
    matched_patterns: [{ id: "distributed_scan" }], signals: signals.map((k, i) => ({ kind: k, severity: i + 1 })), edges,
    classification: { attack: { tier, basis: "analyst", outcome }, execution: { primary: "scripted", ai: "unconfirmed" } },
  });
  const e = (host, route, requests = 1) => ({ host, method: "GET", route, requests });
  return {
    window: { start: "1970-01-01T00:00:00Z", end: "1970-01-02T00:00:00Z" },
    anomalies: [
      an("s1@a", "ip:192.0.2.1", { risk: 90, verdict: "likely_malicious", campaign: "K1", edges: [e("h1", "/a", 5), e("h2", "/b")], start: 1000, outcome: "confirmed", tier: "high", signals: ["scanner_ua", "path_enumeration"] }),
      an("s2@a", "ip:192.0.2.1", { risk: 40, edges: [e("h1", "/a")], start: 5000 }),
      an("s3@b", "ip:192.0.2.2", { risk: 70, verdict: "likely_malicious", cluster: "C1", edges: [e("h2", "/c")], start: 9000, signals: ["scanner_ua"] }),
    ],
    results: [{ session_id: "s4@b", entity: "ip:192.0.2.2", kind: "ip", display: "", start: 20000, end: 20010, types: [], edges: [e("h3", "/d")] }],
    ips: { rows: [
      { ip: "192.0.2.1", baseline: "new", resources: [{ name: "fd", type: "frontdoor" }], cisa: null },
      { ip: "192.0.2.2", baseline: "returning", resources: [{ name: "apim1", type: "apim" }], success_after_block: 3 },
    ] },
  };
}

test("graph: the 100..20 000 node clamp, scope all, determinism and the attrs columns", () => {
  assert.equal(clampNodes(3), 100);
  assert.equal(clampNodes(1e9), VIEW_CAPS.graphNodes);
  assert.equal(clampNodes("x"), 5000);
  // (GF-4) numbers below the minimum give the minimum, not the default
  for (const n of [0, "0", 0.5, "0.5", -3, 50, "50"]) assert.equal(clampNodes(n), 100, String(n));
  for (const n of [null, undefined, "", " "]) assert.equal(clampNodes(n), 5000, String(n));
  const m = new ReportModel(tiny());
  const g = m.graph({});
  assert.equal(g.scope_total, 4, "flagged entities: every session of a flagged entity");
  assert.equal(g.matched, 4);
  assert.equal(g.drawn, 4);
  assert.equal(g.maxNodes, 5000);
  assert.deepEqual(m.graph({}), g, "deterministic");
  const N = g.nodes.id.length;
  for (const [k, v] of Object.entries(g.attrs)) {
    if (k === "patPtr" || k === "resPtr" || k === "sigOPtr") assert.equal(v.length, N + 1, k);
    else if (k !== "patIdx" && k !== "resIdx" && k !== "sigOIdx") assert.equal(v.length, N, k);
  }
  const all = m.graph({ scope: "all" });
  assert.equal(all.scope_total, 4);
  const s1 = g.nodes.id.indexOf("s:s1@a");
  assert.equal(g.attrs.risk[s1], 90);
  assert.equal(g.dict.campaigns[g.attrs.camp[s1]], "K1");
  assert.ok(Number.isNaN(g.attrs.start[g.nodes.id.indexOf("c:ip:192.0.2.1")]), "not applicable to a client");
  assert.equal(m.rowBySid.get("s1@a").sev, 2, "the max signal severity");
  assert.equal(m.rowBySid.get("s4@b").sev, 0);
});

test("graph({filter}): filtered before the cap; matched, scope_total and drawn; the client joins", () => {
  const m = new ReportModel(tiny());
  const g = m.graph({ filter: { verdict: ["likely_malicious"] } });
  assert.equal(g.matched, 2);
  assert.equal(g.scope_total, 4);
  assert.ok(g.filtered);
  assert.deepEqual(g.nodes.id.filter((x) => x.startsWith("s:")).sort(), ["s:s1@a", "s:s3@b"]);
  assert.equal(m.graph({ filter: { baseline: ["new"] } }).matched, 2);
  assert.equal(m.graph({ filter: { resource: "apim1" } }).matched, 2);
  assert.equal(m.graph({ filter: { layer: ["frontdoor"] } }).matched, 2);
  assert.equal(m.graph({ filter: { outcome: ["confirmed"] } }).matched, 1);
  assert.equal(m.graph({ filter: { outcome: ["none"] } }).matched, 1, "the plain result has no outcome");
  assert.equal(m.graph({ filter: { from: 4000, to: 10000 } }).matched, 2, "time overlap");
  assert.equal(m.graph({ filter: { tier: ["ge_medium"] } }).matched, 3);
  assert.equal(m.graph({ filter: { signal: "scanner_ua" } }).matched, 2);
  // the predicate keeps the Anomalies filter's single-value meaning
  const x = m.rowBySid.get("s3@b");
  assert.ok(rowPasses(x, { verdict: "likely_malicious", cluster: "C1" }));
  assert.ok(!rowPasses(x, { verdict: ["benign", "suspicious"] }));
  assert.ok(rowPasses(x, { verdict: [] }), "an empty list is no filter");
  assert.ok(graphPasses(x, normFilter({ baseline: ["returning"] }), { ipRow: (r) => m._ipRowOf(r), layers: m._layers() }));
});

test("graph: the room check leaves no orphan client and no session without its client", { skip: !HAVE_DEMO }, () => {
  for (const scope of ["anomalies", "all"]) {
    for (const maxNodes of [3, 100, 101, 257]) {
      const g = D().graph({ scope, maxNodes });
      const N = g.nodes.id.length;
      assert.ok(N <= Math.max(100, maxNodes));
      assert.equal(g.drawn + g.dropped, g.matched);
      const owns = new Uint8Array(N);
      for (let e = 0; e < g.edges.src.length; e++) if (g.edges.kind[e] === "owns") { owns[g.edges.src[e]]++; owns[g.edges.dst[e]]++; }
      for (let i = 0; i < N; i++) {
        if (g.nodes.kind[i] === "client" || g.nodes.kind[i] === "session") assert.ok(owns[i] > 0, `${scope} ${maxNodes}: ${g.nodes.id[i]} has an owns link`);
      }
      assert.equal(g.nodes.kind.filter((k) => k === "session").length, g.drawn);
      assert.ok(Object.values(g.capped).every((c) => Number.isInteger(c) && c >= 0));
    }
  }
  const big = D().graph({ scope: "all", maxNodes: 1e9 });
  assert.equal(big.maxNodes, VIEW_CAPS.graphNodes);
  assert.equal(big.scope_total, D().rows.length);
});

test("graph: the node cap leaves no host without its route; unfiltered shows every drawn node (GF-2)", { skip: !HAVE_DEMO }, () => {
  for (const scope of ["anomalies", "all"]) {
    for (const maxNodes of [100, 101, 137, 250, 500, 1000]) {
      const g = D().graph({ scope, maxNodes });
      const N = g.nodes.id.length, deg = new Uint32Array(N);
      for (let e = 0; e < g.edges.src.length; e++) { deg[g.edges.src[e]]++; deg[g.edges.dst[e]]++; }
      for (let i = 0; i < N; i++) assert.ok(deg[i] > 0, `${scope} ${maxNodes}: ${g.nodes.id[i]} has a link`);
      const v = visible(buildIndex(g), g, {});
      assert.equal(v.counts.nodes, N, `${scope} ${maxNodes}: every drawn node shows with no filter`);
      assert.equal(v.counts.edges, g.edges.src.length);
    }
  }
});

test("graphfilter: a signal without its own bit matches exactly, in both modes (GF-1)", { skip: !HAVE_DEMO }, () => {
  for (const scope of ["anomalies", "all"]) {
    const g = D().graph({ scope, maxNodes: 20000 });
    const ix = buildIndex(g);
    const sigs = D().graphFacets({ scope }).signals.map(([k]) => k);
    assert.ok(sigs.length > g.dict.signals.length, "the demo has more signals than bits");
    for (const s of sigs) {
      const v = visible(ix, g, { signal: s });
      const want = new Set(D().graph({ scope, maxNodes: 20000, filter: { signal: s } }).nodes.sid.filter(Boolean));
      const got = new Set(g.nodes.sid.filter((x, i) => x && v.mask[i]));
      assert.deepEqual([...got].sort(), [...want].sort(), `${scope} ${s}`);
    }
    assert.equal(visible(ix, g, { signal: "no_such_signal" }).counts.matched, 0);
  }
});

test("graphfilter: the instant mask and the model's filter agree on the demo report", { skip: !HAVE_DEMO }, () => {
  const g = D().graph({});
  const ix = buildIndex(g);
  for (const f of [{ verdict: ["likely_malicious"] }, { tier: ["ge_medium"], exec: ["unknown"] }, { baseline: ["new"] }, { layer: ["apim"] },
    { minRisk: 6 }, { outcome: ["none"] }, { type: ["OUTLIER", "PATTERN"] }, { campaign: "K0018" }, { cisa: ["any"] }, { kind: ["net"] },
    { pattern: "credential_stuffing" }, { ai: ["unconfirmed"], resource: "contoso-fd" }]) {
    const v = visible(ix, g, f);
    const want = new Set(D().graph({ filter: f }).nodes.sid.filter(Boolean));
    const got = new Set(g.nodes.sid.filter((s, i) => s && v.mask[i]));
    assert.deepEqual([...got].sort(), [...want].sort(), JSON.stringify(f));
    assert.equal(v.counts.matched, want.size);
  }
});

test("graphfilter: propagation, kind toggles after it, neighbours, hide isolated, counts and search", () => {
  const m = new ReportModel(tiny());
  const g = m.graph({});
  const ix = buildIndex(g);
  const at = (id) => g.nodes.id.indexOf(id);
  const v = visible(ix, g, { cluster: "C1" });
  const on = (id) => v.nodes[at(id)] === 1;
  assert.ok(on("s:s3@b") && on("c:ip:192.0.2.2") && on("g:C1") && on("r:h2 GET /c") && on("h:h2"), "the session and everything above it");
  assert.ok(!on("s:s4@b") && !on("h:h3") && !on("c:ip:192.0.2.1") && !on("k:K1"));
  assert.equal(v.counts.matched, 1);
  assert.equal(v.counts.sessions, 4);
  assert.equal(v.counts.nodes, 5);
  assert.equal(v.counts.edges, 4);
  for (let e = 0; e < g.edges.src.length; e++) assert.equal(v.edges[e], v.nodes[g.edges.src[e]] && v.nodes[g.edges.dst[e]] ? 1 : 0);
  // kind toggles apply after propagation: hiding sessions keeps their clients
  const k = visible(ix, g, {}, { kinds: G_KINDS.filter((x) => x !== "session") });
  assert.equal(k.nodes[at("s:s1@a")], 0);
  assert.equal(k.nodes[at("c:ip:192.0.2.1")], 1);
  assert.equal(k.counts.edges, g.edges.kind.filter((x) => x === "on").length, "only route-host links keep both ends");
  // ... and hide isolated then drops the clients (no shown link)
  const iso = visible(ix, g, {}, { kinds: G_KINDS.filter((x) => x !== "session"), isolated: true });
  assert.equal(iso.nodes[at("c:ip:192.0.2.1")], 0);
  assert.equal(iso.nodes[at("h:h1")], 1);
  // neighbours of a selection: depth 1 and 2
  const s1 = at("s:s1@a");
  const d1 = visible(ix, g, {}, { depth: 1 }, s1);
  assert.deepEqual([...d1.nodes].map((x, i) => (x ? g.nodes.id[i] : null)).filter(Boolean).sort(),
    ["c:ip:192.0.2.1", "k:K1", "r:h1 GET /a", "r:h2 GET /b", "s:s1@a"]);
  const d2 = visible(ix, g, {}, { depth: 2 }, s1);
  assert.ok(d2.nodes[at("s:s2@a")] && d2.nodes[at("h:h1")] && d2.nodes[at("h:h2")] && !d2.nodes[at("s:s3@b")]);
  assert.equal(visible(ix, g, {}, { depth: 0 }, s1).counts.nodes, g.nodes.id.length, "depth off");
  // (GF-3) a selection the filter or the kind toggles hide is not drawn again by the neighbourhood
  const hid = visible(ix, g, { verdict: ["likely_malicious"] }, { depth: 1 }, at("s:s2@a"));
  assert.equal(hid.nodes[at("s:s2@a")], 0, "filtered out: stays hidden");
  assert.equal(hid.counts.sessionsShown, 0);
  const off = visible(ix, g, {}, { depth: 1, kinds: G_KINDS.filter((x) => x !== "session") }, s1);
  assert.equal(off.nodes[s1], 0, "Sessions toggled off: stays hidden");
  const cl = visible(ix, g, { verdict: ["benign"] }, { depth: 1 }, at("c:ip:192.0.2.1"));
  assert.equal(cl.counts.nodes, 0, "a client whose sessions are all filtered out is not shown alone");
  // search: case-folded, shown nodes only, node order, at most 20
  const hits = search(g, "GET /", v);
  assert.deepEqual(hits.map((h) => h.label), ["GET /c"]);
  assert.deepEqual(search(g, "get /", null).map((h) => h.i), g.nodes.label.map((l, i) => (l.startsWith("GET") ? i : -1)).filter((i) => i >= 0));
  assert.deepEqual(search(g, "", null), []);
  // the session mask with an address filter joins through the owns link
  assert.deepEqual([...sessionMask(g, { baseline: ["returning"] }, ix)].map((x, i) => (x ? g.nodes.sid[i] : null)).filter(Boolean).sort(), ["s3@b", "s4@b"]);
  const deg = shownDegree(ix, v);
  assert.equal(deg[at("s:s3@b")], 3);
  assert.equal(deg[at("s:s4@b")], 0);
  // table rows
  const rows = nodeRows(g, v, deg);
  assert.equal(rows.length, 5);
  assert.ok(rows.every((r) => r.shown === "Yes"));
  const dim = nodeRows(g, v, deg, { all: true, mode: "dim" });
  assert.equal(dim.length, g.nodes.id.length);
  assert.equal(dim.filter((r) => r.shown === "Dimmed").length, g.nodes.id.length - 5);
  const s3 = rows.find((r) => r.sid === "s3@b");
  assert.equal(s3.verdict, "Likely malicious");
  assert.equal(s3.start, "1970-01-01 02:30:00 UTC");
  assert.equal(linkRows(g, v).length, 4);
  assert.equal(linkRows(g, null).length, g.edges.src.length);
});

test("graphfilter: status text, presets, counts of active filters and the canvas label", () => {
  const c = { nodes: 1204, nodesTotal: 4980, edges: 2310, edgesTotal: 9877, matched: 312, sessions: 1950 };
  assert.equal(statusText(c, { dropped: 450, maxNodes: 5000 }),
    "Showing 1,204 of 4,980 nodes and 2,310 of 9,877 links \u00b7 312 of 1,950 drawn sessions match \u00b7 450 sessions in scope not drawn (node cap 5,000).");
  assert.match(statusText(c, { mode: "dim" }), /^Highlighting 1,204 of 4,980 nodes/);
  assert.equal(activeCount({ verdict: [], minRisk: 0, campaign: "" }), 0);
  assert.equal(activeCount({ ...PRESETS.malicious, ...PRESETS.confirmed, minRisk: 10 }), 3);
  assert.deepEqual(normFilter({ verdict: "benign", tier: ["high", "high"], from: 5 }), { verdict: ["benign"], tier: ["high"], from: 5 });
  assert.equal(canvasLabel(12, 3400), "Graph of 12 nodes and 3,400 links. Use Find or the Table view to reach nodes by keyboard.");
});

test("graph hash: round trip, and invalid values dropped (strict IPs, enums, ranges, lengths)", () => {
  const st = { scope: "entity", id: "ip:2001:db8::1|curl/8.1", filter: { verdict: ["likely_malicious", "suspicious"], tier: ["ge_medium"], minRisk: 7,
    from: 1797238800, to: 1797242400, campaign: "K0018", resource: "contoso-fd", es: ["open"], baseline: ["new"], layer: ["apim"], kind: ["ip"] },
  view: { mode: "dim", kinds: ["client", "session", "host"], depth: 2, isolated: true }, max: 12000, q: "admin", tl: "203.0.113.150" };
  const qs = graphParams(st);
  const back = parseGraphParams(qs);
  assert.equal(back.invalid, false);
  assert.deepEqual(back.state, { scope: "entity", id: "ip:2001:db8::1|curl/8.1", filter: normFilter(st.filter), view: st.view, max: 12000, q: "admin", tl: "203.0.113.150" });
  assert.equal(graphParams({ scope: "anomalies", filter: {}, view: { mode: "hide", kinds: G_KINDS }, max: 5000 }), "", "defaults write nothing");
  for (const bad of ["scope=entity&id=ip%3A999.1.1.1", `q=${"a".repeat(500)}`, "v=likely_malicious,evil", "risk=11", "risk=-5", "risk=5.5",
    "max=50", "max=20001", "d=4", "iso=2", "mode=blink", "k=c,x", "tl=1.2.3.0%2F24", "res=a%20b", "pat=%3Cscript%3E", "from=abc", "scope=everything",
    "scope=campaign&id=K%3Cx", "scope=entity&id=user%3A%01x", `scope=entity&id=ip%3A1.2.3.4%7C${"u".repeat(65)}`]) {
    const r = parseGraphParams(bad);
    assert.equal(r.invalid, true, bad);
  }
  const mixed = parseGraphParams("v=benign&risk=200&zz=1&q=ok");
  assert.equal(mixed.invalid, true);
  assert.deepEqual(mixed.state.filter, { verdict: ["benign"] }, "the valid keys stay");
  assert.equal(mixed.state.q, "ok");
  assert.equal(parseGraphParams("zz=1").invalid, false, "unknown keys are ignored");
  assert.equal(validScopeId("entity", "ip:192.0.2.010"), null, "leading zeros are not one exact address");
  assert.equal(validScopeId("entity", "ip:192.0.2.1"), "ip:192.0.2.1");
  assert.equal(validScopeId("entity", "user:alice"), "user:alice");
  assert.equal(validScopeId("cluster", "C12"), "C12");
  assert.equal(validScopeId("anomalies", "C12"), null);
  // from / to are clamped to the report window
  const w = { start: "2026-12-14T00:00:06Z", end: "2026-12-14T23:59:56Z" };
  const c = clampTime({ from: 0, to: 9e12 }, w);
  assert.deepEqual(c, { from: Date.parse(w.start) / 1000, to: Date.parse(w.end) / 1000 });
});

test("graphFacets: counts per option, resources n of N, the time bins and the run's abilities", { skip: !HAVE_DEMO }, () => {
  const f = D().graphFacets({});
  const g = D().graph({});
  assert.equal(f.scope_total, g.scope_total);
  assert.equal(f.time.bins.length, 48);
  assert.equal(f.time.bins.reduce((a, b) => a + b, 0), f.scope_total);
  assert.ok(f.resources.length <= 50 && f.resources_total >= f.resources.length);
  assert.equal(f.compared, true);
  assert.equal(f.cold, false);
  assert.equal(f.hasCisa, true);
  assert.ok(f.exec.some(([k]) => k === "unknown"));
  const sum = (pairs) => pairs.reduce((a, [, n]) => a + n, 0);
  assert.equal(sum(f.verdicts) + D().graph({ filter: {} }).nodes.sid.filter((s) => s && !D().rowBySid.get(s).verdict).length, f.scope_total);
  assert.deepEqual(D().graphFacets({}), f, "deterministic");
  const t = new ReportModel(tiny()).graphFacets({ scope: "all" });
  assert.deepEqual(t.baseline, [["new", 2], ["returning", 2]]);
  assert.deepEqual(t.layers, [["apim", 2], ["frontdoor", 2]]);
});

test("graph: the Splunk context filters join through the address rows (ES bits, options, counts)", () => {
  const r = tiny();
  r.context = { version: 1, sources: { notables: { status: "ok" }, ti: { status: "ok" }, risk: { status: "ok" } }, ips: {} };
  r.ips.rows[0].ctx = { nb: 2, open: 1 };
  const m = new ReportModel(r);
  const f = m.graphFacets({ scope: "all" });
  assert.equal(f.hasContext, true);
  assert.ok(f.esOptions.some(([k]) => k === "open"));
  assert.deepEqual(f.es, [["notables", 2], ["open", 2]]);
  const g = m.graph({ scope: "all" });
  assert.equal(m.graph({ scope: "all", filter: { es: ["open"] } }).matched, 2);
  const v = visible(buildIndex(g), g, { es: ["open"] });
  assert.equal(v.counts.matched, 2);
  assert.equal(v.nodes[g.nodes.id.indexOf("c:ip:192.0.2.2")], 0);
});
