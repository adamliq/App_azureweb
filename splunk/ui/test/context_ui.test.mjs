// ui/model/context.js (design section 11): the pure helpers the Threat IPs column, filters,
// tile, gap list, panel, links and Assets marks use. Reports come from the frozen context
// vectors (tests/fixtures/context/vectors.json) through engine/context.js attach().
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import * as C from "../src/engine/context.js";
import * as M from "../src/ui/model/context.js";
import { ipsPage } from "../src/ui/model/ips.js";
import { withoutContext } from "../src/ui/model/report.js";
import { VIEW_QUERIES } from "../src/ui/model/api.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..", "..", "..");
const vec = JSON.parse(readFileSync(join(ROOT, "tests", "fixtures", "context", "vectors.json"), "utf8"));
const clone = (x) => JSON.parse(JSON.stringify(x));

function report(name) {
  const c = vec.cases.find((x) => x.name === name);
  const rep = clone(c.input.report);
  C.attach(rep, clone(c.input.ctx_input), clone(c.input.cfg));
  return rep;
}
const row = (r, ip) => r.ips.rows.find((x) => x.ip === ip);
const LOC = { origin: "https://splunk.example:8000", pathname: "/fr-FR/app/webprint/webprint" };

test("no context: every helper answers 'not available', never 0", () => {
  const r = report("absent");
  assert.equal(M.ctxOf(r), null);
  assert.deepEqual(M.ctxSummary(r), { available: false });
  assert.equal(M.ctxTile(r), null);
  assert.equal(M.gapList(r).available, false);
  const cell = M.ctxCell(r.ips.rows[0], null);
  assert.equal(cell.empty, true);
  assert.notEqual(cell.parts[0].t, "0");
  assert.equal(M.assetMarks(r, ["192.0.2.10"]).available, false);
});

test("not available: the reason sentence, the tile has no zero counts", () => {
  const r = report("not_available");
  const c = M.ctxOf(r);
  assert.ok(c);
  const t = M.ctxTile(r);
  assert.equal(t.notables, null);
  assert.equal(typeof t.reason, "string");
  assert.ok(t.reason.length > 10);
  for (const x of r.ips.rows) {
    const cell = M.ctxCell(x, c);
    assert.ok(!cell.parts.some((p) => p.t === "0"), `${x.ip} shows 0 without access`);
  }
  for (const [k, , why] of M.ctxFilterOptions(c)) if (k !== "any" && k !== "ti") assert.ok(why === null || typeof why === "string");
});

test("cell, TI tag, sort key and filters (macro mode, feed)", () => {
  const r = report("notables_risk_macro");
  const c = M.ctxOf(r);
  const hot = row(r, "203.0.113.150");
  const cell = M.ctxCell(hot, c, c.fetched_at + 60);
  assert.equal(cell.empty, false);
  assert.ok(cell.parts.some((p) => p.kind === "open" && p.glyph === "\u25cf" && p.t === "2 open"));
  assert.ok(cell.parts.some((p) => p.kind === "risk" && /^ES risk 140$/.test(p.t)));
  assert.match(cell.title, /^ES context, never used for the verdict\./);
  assert.match(cell.title, /ES as of just now/);
  const zero = M.ctxCell(row(r, "192.0.2.10"), c);
  assert.equal(zero.parts[0].t, "0");
  assert.deepEqual(M.tiTag(hot, c), { text: "TI", title: "Fed WEB-031 (scored); weight 80" });
  assert.equal(M.tiTag(row(r, "192.0.2.88"), c), null);
  assert.deepEqual(M.ctxSortKey(hot), [2, 5, 4, 140.12]);
  assert.deepEqual(M.ctxSortKey({ ip: "x" }), [-2, -2, -2, -2]);
  const pick = (f, opt = {}) => r.ips.rows.filter((x) => M.ctxWant(x, f, { context: c, ...opt })).map((x) => x.ip).sort();
  assert.deepEqual(pick("open"), ["203.0.113.150"]);
  assert.deepEqual(pick("notables"), ["192.0.2.77", "192.0.2.88", "203.0.113.150"]);
  assert.deepEqual(pick("gap"), ["198.51.100.9"]);
  assert.deepEqual(pick("closed"), ["192.0.2.77"]);
  assert.deepEqual(pick("prior"), ["192.0.2.88", "203.0.113.150"]);
  assert.equal(pick("any").length, r.ips.rows.length);
  assert.equal(pick("ti").length, 6);
});

test("ipsPage filters and sorts by the ES column; rows carry their context entry", () => {
  const r = report("notables_risk_macro");
  const p = ipsPage(r, { es: "notables", sort: "es", desc: true, limit: 50 });
  const ips = p.rows.map((x) => x.ip);
  assert.equal(ips[0], "203.0.113.150");
  assert.equal(ips.length, 3);
  assert.ok(p.rows.every((x) => "ctx_ips" in x));
});

test("pending: every filter but 'any' is disabled; raw mode disables open and closed", () => {
  const c = M.ctxOf(report("notables_risk_macro"));
  for (const [k, , why] of M.ctxFilterOptions(c, { pending: true })) assert.equal(why === null, k === "any", k);
  const raw = M.ctxOf(report("notables_raw_mode"));
  const opt = Object.fromEntries(M.ctxFilterOptions(raw).map(([k, , w]) => [k, w]));
  assert.match(opt.open, /workflow status is unknown/);
  assert.match(opt.closed, /workflow status is unknown/);
  assert.equal(opt.notables, null);
  assert.equal(M.closedList(report("notables_raw_mode")).available, false);
});

test("tile, gap list (TI-only hidden by default) and closed list", () => {
  const r = report("notables_risk_macro");
  const t = M.ctxTile(r);
  assert.deepEqual(t.notables, { n: 3, open: 1 });
  assert.equal(t.closed.n, 1);
  const g = M.gapList(r);
  assert.equal(g.available, true);
  assert.deepEqual(g.rows.map((x) => x.ip), ["198.51.100.9"]);
  assert.equal(M.closedList(r).rows[0].ip, "192.0.2.77");
  // a TI-only gap is hidden unless asked for
  const r2 = clone(r);
  Object.assign(row(r2, "198.51.100.7").ctx, { gap: true, ti_only: true });
  assert.equal(M.gapList(r2).hidden, 1);
  assert.equal(M.gapList(r2, { hideTiOnly: false }).rows.length, 2);
});

test("stale after 24 h; the summary strips the per-address map", () => {
  const r = report("notables_risk_macro");
  const c = M.ctxOf(r);
  assert.equal(M.asOf(c, c.fetched_at + 3600).stale, false);
  const old = M.asOf(c, c.fetched_at + 2 * 86400 + 1);
  assert.equal(old.stale, true);
  assert.match(old.text, /days ago/);
  const s = M.ctxSummary(r);
  assert.equal(s.available, true);
  assert.equal("ips" in s, false);
  assert.ok(Array.isArray(s.notes));
  const bare = withoutContext(r);
  assert.equal("context" in bare, false);
  assert.ok(bare.ips.rows.every((x) => !("ctx" in x)));
  assert.ok(r.context, "withoutContext does not touch the source");
});

test("the panel: scored and context-only kept apart; not-in-scope addresses", () => {
  const r = report("notables_risk_macro");
  const p = M.ctxPanel(r, "203.0.113.150", M.ctxOf(r).fetched_at);
  assert.equal(p.available, true);
  assert.equal(p.inScope, true);
  const q = M.ctxPanel(r, "10.9.9.9");
  assert.equal(q.inScope, false);
  const line = M.compactLine(p);
  assert.ok(line === null || /^Splunk context: /.test(line) || typeof line === "string");
});

test("Incident Review link: locale, origin, validated event id", () => {
  const u = M.incidentReviewUrl({ eventId: "ABC-123@notable", eventTime: 1789500000, location: LOC });
  const url = new URL(u);
  assert.equal(url.origin, LOC.origin);
  assert.equal(url.pathname, "/fr-FR/app/SplunkEnterpriseSecuritySuite/incident_review");
  assert.equal(url.searchParams.get("search"), "event_id=ABC-123@notable");
  assert.equal(url.searchParams.get("earliest"), "1789413600");
  assert.equal(M.incidentReviewUrl({ eventId: "x\" OR 1=1", location: LOC }), null);
  assert.equal(M.incidentReviewUrl({ eventId: "a b", location: LOC }), null);
  assert.equal(M.incidentReviewUrl({ eventId: "a".repeat(201), location: LOC }), null);
  assert.equal(M.incidentReviewUrl({ eventId: "ok", location: { origin: "javascript:alert(1)", pathname: "/" } }), null);
  assert.equal(M.incidentReviewUrl({ eventId: "ok", location: LOC, root: "//evil.example" }).startsWith(LOC.origin + "/fr-FR/"), true);
  assert.equal(new URL(M.incidentReviewUrl({ eventId: "ok", location: { ...LOC, pathname: "/<x>/app" } })).pathname.split("/")[1], "en-US");
  assert.equal(M.localeOf("/de-DE/app/x"), "de-DE");
  assert.equal(M.localeOf("/javascript:/app"), "en-US");
});

test("Show in Search link: validated address and field names only", () => {
  const u = new URL(M.notablesSearchUrl({ ip: "192.0.2.7", fields: ["src", "dest", "bad field", "wp_x"], location: LOC }));
  assert.equal(u.origin, LOC.origin);
  const q = u.searchParams.get("q");
  assert.match(q, /TERM\(192\.0\.2\.7\*\)/);
  assert.ok(!/bad field|wp_x/.test(q));
  assert.equal(M.notablesSearchUrl({ ip: "192.0.2.7 | delete", fields: ["src"], location: LOC }), null);
  assert.equal(M.notablesSearchUrl({ ip: "192.0.2.7", fields: ["src)|x"], location: LOC }), null);
});

test("links: only in Splunk with ES; imported reports need the same ES major", () => {
  const c = M.ctxOf(report("notables_risk_macro"));
  assert.equal(M.linksAllowed(c, { inSplunk: false }), false);
  assert.equal(M.linksAllowed(c, { inSplunk: true }), !!c.es?.present);
  assert.equal(M.linksAllowed(c, { inSplunk: true, readOnly: true, siteEs: null }), false);
});

test("Assets marks: precedence of open over notable, TI flag, the 30 % rule", () => {
  const r = report("notables_risk_macro");
  assert.equal(M.assetMark(row(r, "203.0.113.150")).glyph, "\u25cf");
  assert.equal(M.assetMark(row(r, "192.0.2.77")).glyph, "\u25cb");
  assert.equal(M.assetMark(row(r, "192.0.2.99")), null);
  assert.equal(M.assetMarkText(M.assetMark(row(r, "203.0.113.150"))), ", open ES notable, ES risk 140, threat intel 80 (scored)");
  const few = M.assetMarks(r, ["203.0.113.150", "192.0.2.99", "192.0.2.88", "10.0.0.1"]);
  assert.equal(few.share, 0.5);
  assert.equal(few.defaultOn, false);
  assert.match(few.note, /50%/);
  const many = M.assetMarks(r, ["203.0.113.150", "192.0.2.99", "10.0.0.1", "10.0.0.2"]);
  assert.equal(many.defaultOn, true);
});

test("the engine answers the context view queries too", () => {
  for (const q of ["ctxSummary", "ctxLists", "ctxPanel"]) assert.ok(VIEW_QUERIES.includes(q), q);
  const src = readFileSync(join(here, "..", "src", "engine", "index.js"), "utf8");
  for (const q of ["ctxSummary", "ctxLists", "ctxPanel"]) assert.match(src, new RegExp(`VIEW_METHODS = \\[[^\\]]*"${q}"`));
  const host = readFileSync(join(here, "..", "src", "worker", "host.js"), "utf8");
  for (const m of ["ctxSettings", "ctxSetSettings", "ctxProbe", "ctxStatus", "ctxFetch", "ctxApply", "ctxExportInput"]) assert.ok(host.includes(`"${m}"`), m);
});

test("labels: every reason and partial code has a fixed sentence", async () => {
  const L = await import("../src/ui/labels.js");
  for (const k of ["disabled", "no_es", "no_macro", "no_lookup", "not_shared", "no_index", "no_access", "empty", "too_large", "timeout", "interrupted", "session_expired", "not_splunk", "error"]) {
    assert.equal(typeof L.ctxReason(k), "string", k);
    assert.ok(!/\b0\b/.test(L.ctxReason(k)), k);
  }
  assert.equal(typeof L.ctxReason("<script>"), "string");
  assert.ok(!L.ctxReason("<script>").includes("<script>"));
});

test("risk lookup failed for one address: 'lookup failed', never 'ES risk score 0' (review F4, CTX-SEC-1)", () => {
  const c = vec.cases.find((x) => x.name === "notables_risk_macro");
  const ip = "203.0.113.150";
  const ci = clone(c.input.ctx_input);
  ci.risk.rows = ci.risk.rows.filter((x) => x.wp_ip !== ip);
  Object.assign(ci.risk, { failed_ips: [ip], status: "partial", partial: ["failed"] });
  const r = clone(c.input.report);
  C.attach(r, C.validateInput(ci).input, clone(c.input.cfg));
  assert.equal(row(r, ip).ctx.risk, null);
  assert.ok(M.ctxOf(r).failed.includes(ip));
  const p = M.ctxPanel(r, ip, M.ctxOf(r).fetched_at);
  assert.deepEqual([p.risk.ok, p.risk.failed, p.risk.score], [false, true, undefined]);
  assert.match(p.risk.reason, /lookup failed.*not 0/);
  assert.match(M.compactLine(p), /ES risk: lookup failed/);
  assert.match(M.ctxCell(row(r, ip), M.ctxOf(r)).title, /Risk: lookup failed/);
  // an address that was looked up and has no risk event still reads 0
  const other = report("notables_risk_macro");
  const zero = other.ips.rows.find((x) => x.ctx && x.ctx.risk === 0);
  if (zero) assert.deepEqual([M.ctxPanel(other, zero.ip).risk.ok, M.ctxPanel(other, zero.ip).risk.score], [true, 0]);
});

test("Assets mark text: '(scored)' only for a hit that fed WEB-031 (review F8)", () => {
  const r = report("ti_display_mode");
  const hits = r.ips.rows.filter((x) => x.ctx?.ti?.hit);
  assert.ok(hits.length > 0);
  for (const x of hits) {
    assert.equal(x.ctx.ti.fed, false);
    assert.match(M.assetMarkText(M.assetMark(x)), /threat intel( \d+)? \(not scored\)$/);
  }
  const f = report("notables_risk_macro");
  assert.equal(M.assetMarkText(M.assetMark(row(f, "203.0.113.150"))), ", open ES notable, ES risk 140, threat intel 80 (scored)");
  assert.equal(M.assetMarkText({ mark: null, ti: true, fed: false, w: null }), ", threat intel (not scored)");
});

test("settings saved while a post-pass runs: the stale result is dropped and pending cleared (review F5)", async () => {
  const E = await import("../src/engine/index.js");
  const { ReportModel } = await import("../src/ui/model/report.js");
  const rep = clone(vec.cases.find((x) => x.name === "notables_risk_macro").input.report);
  rep.window = { start: 1797206400, end: 1797292800 };
  const files = new Map(), events = [];
  const host = { args: { user: "u" }, emit: (e) => events.push(e), ufs: { read: async (p) => files.get(p) || null, write: async (p, b) => files.set(p, b) } };
  const s = new E.EngineSession();
  s.runs.set("run-1", new ReportModel(rep, { runId: "run-1", label: "x", source: "engine", readOnly: false }));
  s.current = "run-1";
  s.ctxRuns.set("run-1", { gen: 0, pending: true, input: null, feedSha: null, error: null, window: [1797206400, 1797292800], fetchWindow: null, target: null, probe: null });
  host.wpEngine = s;
  const gates = [];
  const probe = { at: Date.now() / 1000, es: { present: true, version: "8.2.1" }, sources: { notables: { status: "ok" }, risk: { status: "ok" }, threat_activity: { status: "off" }, ti: { status: "off" } } };
  host.wpSource = { client: {}, semaphore: null }; host.wpSourceFor = host.args;
  host.wpCtx = { probe: async () => probe, ti: async () => ({ status: "off", reason: "disabled", mode: "off" }),
    postpass: async () => { await new Promise((r) => gates.push(r));
      return { notables: { status: "ok", rows: [], mode: "macro", plan: "prefix_pipe", chunks: "1", failed_ips: [], truncated_ips: "0", warnings: [] },
        risk: { status: "off", reason: "disabled" }, threat_activity: { status: "off", reason: "disabled" } }; } };
  host.wpCtxFor = host.wpSource;
  const m = E.engineMethods();
  await m.ctxSetSettings({ settings: { enabled: true } }, host);
  const wait = async () => { while (!gates.length) await new Promise((r) => setTimeout(r, 2)); return gates.shift(); };
  // a settings change while the post-pass runs: the result is stale and pending ends
  const p = m.ctxFetch({ runId: "run-1" }, host);
  const g1 = await wait();
  assert.equal((await m.ctxStatus({ runId: "run-1" }, host)).run.pending, true);
  await m.ctxSetSettings({ settings: { enabled: true, lookback_days: 30 } }, host);
  g1();
  assert.deepEqual(await p, { applied: false, stale: true });
  const st = (await m.ctxStatus({ runId: "run-1" }, host)).run;
  assert.deepEqual([st.pending, st.hasInput], [false, false]);
  assert.equal(events.filter((e) => e.type === "ctxChanged").at(-1).pending, false);
  // a newer fetch started meanwhile keeps pending until it ends; only it applies
  const a = m.ctxFetch({ runId: "run-1" }, host);
  const ga = await wait();
  const b = m.ctxFetch({ runId: "run-1" }, host);
  const gb = await wait();
  ga();
  assert.deepEqual(await a, { applied: false, stale: true });
  assert.equal((await m.ctxStatus({ runId: "run-1" }, host)).run.pending, true);
  gb();
  assert.equal((await b).applied, true);
  assert.deepEqual([(await m.ctxStatus({ runId: "run-1" }, host)).run.pending, (await m.ctxStatus({ runId: "run-1" }, host)).run.hasInput], [false, true]);
});

test("Assets marks over the report's columns: marked addresses, compact lines, campaign counts; nothing without context", () => {
  const none = report("absent");
  assert.deepEqual(M.assetMarksOf(none), { available: false });
  const r = report("notables_risk_macro");
  // the vectors' report has no assets block: give it the columns of three addresses and a campaign
  const ips = ["203.0.113.150", "192.0.2.77", "192.0.2.99"];
  r.assets = { cols: { fields: ["kind", "key", "members"], data: [...ips.map((ip) => [0, ip, 1]), [1, "K0001", 3], [1, "K0002", 1]] } };
  r.campaigns = [{ id: "K0001", ips: ["203.0.113.150", "192.0.2.77", "192.0.2.99"] }, { id: "K0002", ips: ["192.0.2.99"] }];
  const a = M.assetMarksOf(r);
  assert.equal(a.available, true);
  assert.deepEqual(Object.keys(a.ips).sort(), ["192.0.2.77", "203.0.113.150"]);
  assert.equal(a.ips["203.0.113.150"].glyph, "\u25cf");
  assert.equal(Math.round(a.ips["203.0.113.150"].risk), 140);
  assert.match(a.lines["203.0.113.150"], /^ES context: \d+ notables \(\d+ open\) \u00b7 ES risk 140 \u00b7 TI 80 \(scored\)$/);
  assert.deepEqual(a.camps, { K0001: { open: 1, notable: 1, unknown: 0, ti: 2 } });
  assert.equal(M.campMarkLabel(a.camps.K0001), " \u00b7 1\u25cf");
  assert.equal(M.campMarkLabel({ open: 0, notable: 2, ti: 0 }), " \u00b7 2\u25cb");
  assert.equal(M.campMarkLabel({ open: 0, notable: 0, ti: 1 }), "");
  assert.equal(M.campMarkText(a.camps.K0001), ", 1 member with an open ES notable, 1 member with ES notables (none open), 2 with threat intel");
  assert.equal(M.campMarkText(undefined), "");
  // structured-cloneable (it crosses the worker boundary)
  assert.deepEqual(structuredClone(a), a);
});

test("Assets marks never read 0: no notable, a risk of 0 or a failed lookup gives no mark and no risk text", () => {
  assert.equal(M.assetMark({ ip: "x", ctx: { nb: 0, open: 0, risk: 0 } }), null);
  assert.equal(M.assetMark({ ip: "x", ctx: { nb: null, open: null, risk: null } }), null);
  assert.equal(M.assetMark({ ip: "x" }), null);
  const m = M.assetMark({ ip: "x", ctx: { nb: 2, open: 0, risk: null } });
  assert.equal(m.glyph, "\u25cb");
  assert.equal(m.risk, null);
  assert.equal(M.assetMarkText(m), ", ES notable");
  assert.equal(M.assetMarkText(M.assetMark({ ip: "x", ctx: { nb: 2, open: 0, risk: 0 } })), ", ES notable");
  assert.equal(M.assetMarkText(M.assetMark({ ip: "x", ctx: { nb: 2, open: 1, risk: 0.3 } })), ", open ES notable, ES risk <1");
  assert.equal(M.assetMarkText(null), "");
  // the 30 % rule over the visible address columns
  const d = M.marksDefault((ip) => ip === "a", ["a", "b", "c", "d"]);
  assert.deepEqual([d.share, d.defaultOn, d.note], [0.25, true, null]);
  const e = M.marksDefault((ip) => ip !== "d", ["a", "b", "c", "d"]);
  assert.equal(e.defaultOn, false);
  assert.match(e.note, /75% of the visible address columns/);
  assert.equal(M.marksDefault(() => true, []).defaultOn, true);
});

test("the engine answers the Assets marks query", () => {
  assert.ok(VIEW_QUERIES.includes("ctxAssetMarks"));
  const src = readFileSync(join(here, "..", "src", "engine", "index.js"), "utf8");
  assert.match(src, /VIEW_METHODS = \[[^\]]*"ctxAssetMarks"/);
});

test("Assets marks: an unknown open status (raw mode, status not known) never reads 'none open' (review F1)", () => {
  const r = { context: { version: 1, sources: { notables: { status: "ok", mode: "raw" }, ti: { status: "ok" }, risk: { status: "ok" } }, scope: {} },
    ips: { rows: [{ ip: "198.51.100.7", ctx: { nb: 3, open: null, risk: null, ti: { hit: false } } }, { ip: "198.51.100.8", ctx: { nb: 2, open: null, risk: null, ti: { hit: false } } },
      { ip: "198.51.100.9", ctx: { nb: 1, open: 0, risk: null, ti: { hit: false } } }] },
    assets: { cols: { fields: ["kind", "key"], data: [[0, "198.51.100.7"], [1, "K0001"]] } },
    campaigns: [{ id: "K0001", ips: ["198.51.100.7", "198.51.100.8", "198.51.100.9"] }] };
  const a = M.assetMarksOf(r);
  const m = a.ips["198.51.100.7"];
  assert.deepEqual([m.mark, m.openUnknown, m.glyph], ["notable", true, "\u25cb"]);
  assert.equal(M.assetMarkText(m), ", ES notable (open status unknown)");
  assert.equal(M.assetMark(r.ips.rows[2]).openUnknown, false);
  assert.equal(M.assetMarkText(M.assetMark(r.ips.rows[2])), ", ES notable");
  assert.deepEqual(a.camps.K0001, { open: 0, notable: 1, unknown: 2, ti: 0 });
  assert.equal(M.campMarkLabel(a.camps.K0001), " \u00b7 3\u25cb");
  const t = M.campMarkText(a.camps.K0001);
  assert.equal(t, ", 1 member with ES notables (none open), 2 members with ES notables (open status unknown)");
  assert.equal(M.campMarkText({ open: 0, notable: 0, unknown: 2, ti: 0 }), ", 2 members with ES notables (open status unknown)");
  assert.ok(!/none open/.test(M.campMarkText({ open: 0, notable: 0, unknown: 2, ti: 0 })));
});

test("ES risk under 0.5 reads '<1' in the compact line too, never 'ES risk 0' (review F2)", () => {
  assert.equal(M.riskText(0.3), "<1");
  assert.equal(M.riskText(0.5), "1");
  assert.equal(M.riskText(140.2), "140");
  for (const v of [0, null, undefined, -1, NaN, "0.3"]) assert.equal(M.riskText(v), null, String(v));
  const r = report("notables_risk_macro");
  const ip = "203.0.113.150";
  row(r, ip).ctx.risk = 0.3;
  r.assets = { cols: { fields: ["kind", "key"], data: [[0, ip]] } };
  const a = M.assetMarksOf(r);
  assert.match(M.assetMarkText(a.ips[ip]), /, ES risk <1,/);
  assert.match(a.lines[ip], / \u00b7 ES risk <1 \u00b7 /);
  assert.ok(!/ES risk 0\b/.test(a.lines[ip]));
  assert.match(M.compactLine(M.ctxPanel(r, ip)), /ES risk <1/);
});
