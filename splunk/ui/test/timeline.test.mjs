// The per-IP time lapse page model (time lapse design 1.2): bucket labels and steps, the strict
// address check, rebinning, ReportModel.ipTimeline from a stored timeline (IPS v4) and the
// lower-bound fallback from sessions (an older report), markers, resource lanes and the CSV.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

import { ReportModel } from "../src/ui/model/report.js";
import { ipRowsIndex } from "../src/ui/model/ips.js";
import { strictIp, stepText, stepAdj, stepLabel, stepRange, allowedSteps, rebin, fromEngine, fromSessions, outcomeByBucket,
  thinOf, classText, execNames, tableRows, toCsv, csvName, cursorText, TL_CAPS, EXEC_BITS, STEP_LABEL } from "../src/ui/model/timeline.js";
import { timelineStep } from "../src/engine/ipstats.js";
import { tlNotes } from "../src/ui/labels.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const report = () => JSON.parse(gunzipSync(readFileSync(join(ROOT, "docs", "demo", "data", "report.py.json.gz"))).toString("utf8"));
let demo;
const M = () => (demo ||= new ReportModel(report(), { runId: "demo" }));
const IP = "203.0.113.150";
const sum = (a) => a.reduce((s, x) => s + x, 0);

test("strictIp: one exact address in canonical text, nothing else", () => {
  assert.equal(strictIp("203.0.113.150"), "203.0.113.150");
  assert.equal(strictIp(" 203.0.113.150 "), "203.0.113.150");
  assert.equal(strictIp("2001:DB8::1"), "2001:db8::1");
  for (const bad of ["203.0.113.150/32", "203.0.113.0/24", "ip:203.0.113.150", "999.1.1.1", "1.2.3.4 5.6.7.8", "1.2.3.4,5.6.7.8",
    "", null, undefined, 42, "01.2.3.4", "1.2.3.4\u0000", "<script>", "a".repeat(46), "1.2.3", "::ffff:1.2.3.4x"]) {
    assert.equal(strictIp(bad), null, String(bad));
  }
});

test("steps: labels, adjectives, the allowed rebin steps nest and stay under 400 buckets", () => {
  assert.equal(stepText(60), "1 minute");
  assert.equal(stepText(900), "15 minutes");
  assert.equal(stepText(3600), "1 hour");
  assert.equal(stepText(86400), "1 day");
  assert.equal(stepText(4 * 86400), "4 days");
  assert.equal(stepAdj(900), "15-minute");
  assert.equal(stepAdj(2 * 86400), "2-day");
  assert.deepEqual(Object.keys(STEP_LABEL).map(Number), [60, 300, 900, 3600, 86400]);
  const t = Date.UTC(2026, 11, 24, 14, 0) / 1000;
  assert.equal(stepLabel(t, 900), "Dec 24 14:00\u201314:15");
  assert.equal(stepLabel(Date.UTC(2026, 11, 24, 23, 0) / 1000, 3600), "Dec 24 23:00\u201300:00");
  assert.equal(stepLabel(Date.UTC(2026, 11, 24) / 1000, 86400), "Dec 24");
  assert.equal(stepLabel(Date.UTC(2026, 11, 24) / 1000, 4 * 86400), "Dec 24\u2013Dec 27");
  assert.equal(stepRange(t, 900), "14:00\u201314:15");
  // every allowed step is a multiple of the base and gives at most 400 buckets
  const f = t, l = t + 3 * 86400;
  const [base] = timelineStep(f, l);
  const st = allowedSteps(base, f, l);
  assert.equal(st[0], base);
  assert.deepEqual(st, [3600, 86400, 172800, 345600]);
  for (const s of st) assert.ok(s % base === 0 && Math.floor(l / s) - Math.floor(f / s) + 1 >= (s === base ? 1 : 2));
  assert.deepEqual(allowedSteps(60, t, t + 7000), [60, 300, 900, 3600]);
  for (const s of allowedSteps(86400 * 2, 0, 86400 * 700)) assert.ok(s % (86400 * 2) === 0 && Math.floor(86400 * 700 / s) + 1 <= 400);
  assert.deepEqual(allowedSteps(0, 0, 1), []);
});

test("rebin: counts sum, active is the peak, tier max, execution bits OR, outcome strongest; exact because the steps nest", () => {
  const d = fromSessions([
    { start: 0, end: 59, requests: 3, anomalous: true, blocked: 1, s2xx: 2, s4xx: 1, max_sev: 2, tier: "low", exec: "scripted", outcome: "attempted" },
    { start: 70, end: 400, requests: 5, s5xx: 5, max_sev: 3, tier: "high", exec: "unknown", outcome: "indicated" },
    { start: 130, end: 130, requests: 1, s_none: 1, tier: null, exec: null },
  ], 60, 0, 8);
  assert.equal(d.lower_bound, true);
  assert.deepEqual(d.cols.started, [1, 1, 1, 0, 0, 0, 0, 0]);
  assert.deepEqual(d.cols.active, [1, 1, 2, 1, 1, 1, 1, 0]);
  assert.deepEqual(d.outcome, ["attempted", "indicated", null, null, null, null, null, null]);
  const r = rebin(d, 300);
  assert.equal(r.nb, 2);
  assert.deepEqual(r.cols.requests, [9, 0]);
  assert.deepEqual(r.cols.started, [3, 0]);
  assert.deepEqual(r.cols.active, [2, 1], "peak sessions active");
  assert.deepEqual(r.cols.tier_max, [3, -1]);
  assert.deepEqual(r.cols.max_sev, [3, 0]);
  assert.equal(r.cols.exec_mask[0], (1 << EXEC_BITS.indexOf("scripted")) | (1 << EXEC_BITS.indexOf("unknown")));
  assert.deepEqual(r.outcome, ["indicated", null]);
  assert.equal(r.lower_bound, true);
  assert.equal(rebin(d, 60), d);
  assert.throws(() => rebin(d, 90), /multiple/);
  // the rebin of a rebin is the direct rebin
  const v = M().ipTimeline({ ip: IP });
  const d0 = fromEngine(M().r.ips.rows.find((x) => x.ip === IP));
  assert.deepEqual(rebin(rebin(d0, 300), 3600).cols, rebin(d0, 3600).cols);
  assert.equal(sum(rebin(d0, 3600).cols.requests), sum(v.buckets.requests));
});

test("ipTimeline (engine source): the stored buckets, their sums equal the row, markers and Azure lanes", () => {
  const m = M();
  const row = m.r.ips.rows.find((x) => x.ip === IP);
  const v = m.ipTimeline({ ip: IP });
  assert.equal(v.available, true);
  assert.equal(v.source, "engine");
  assert.equal(v.reason, "listed");
  assert.equal(v.lower_bound, false);
  assert.equal(v.basis, "session_start");
  assert.equal(v.step, row.timeline.step);
  assert.equal(v.nb, row.timeline.nb);
  assert.ok(v.nb <= TL_CAPS.buckets);
  // T-PY-3 on the page side: status and blocks of the buckets are the row's (the address has no thin sessions)
  assert.equal(sum(v.buckets.s2xx), row.status["2xx"]);
  assert.equal(sum(v.buckets.s4xx), row.status["4xx"]);
  assert.equal(sum(v.buckets.s5xx), row.status["5xx"]);
  assert.equal(sum(v.buckets.blocked), row.waf.block);
  assert.equal(sum(v.buckets.requests) + v.thin.requests, row.requests);
  assert.equal(sum(v.buckets.started), row.sessions);
  // every column has nb entries
  for (const k of ["i", "started", "active", "requests", "tier_max", "exec_mask", "outcome", "new_resources", "notes"]) assert.equal(v.buckets[k].length, v.nb, k);
  // markers: sorted, capped, first block measured from the first malicious request
  const ts = v.markers.map((k) => k.t);
  assert.deepEqual(ts, [...ts].sort((a, b) => a - b));
  assert.ok(v.markers.length <= TL_CAPS.markers);
  const fb = v.markers.find((k) => k.kind === "first_block");
  assert.equal(fb.t, row.first_malicious + row.time_to_block_s);
  const kc = v.markers.filter((k) => k.kind === "killchain");
  assert.ok(kc.length > 0 && kc.every((k) => k.scope === "campaign" && /campaign-level; may involve other addresses/.test(k.label)));
  assert.ok(v.notes.some((n) => /^Kill-chain events are campaign-level/.test(n)));
  // the address is an Assets column: lanes with times, ordered by (first, name)
  assert.equal(v.resources.source, "assets");
  assert.ok(v.resources.lanes.length > 0 && v.resources.lanes.every((x) => x.first !== null));
  assert.equal(v.resources.total, v.resources.shown);
  // sessions lane: sorted by (start, sid), the signals-basis tier
  assert.equal(v.sessions.total, v.sessions.n);
  assert.ok(v.sessions.tier.every((x) => x === null || ["none", "low", "medium", "high"].includes(x)));
  // the words never claim success
  assert.doesNotMatch(JSON.stringify(v), /succeeded/);
  // a rebinned view: same totals, the peak note
  const h = m.ipTimeline({ ip: IP, step: 3600 });
  assert.equal(h.step, 3600);
  assert.equal(h.rebinned, true);
  assert.equal(sum(h.buckets.requests), sum(v.buckets.requests));
  assert.ok(h.notes.includes("Sessions active is the peak within each bucket at this size."));
  // a step that is not allowed falls back to the stored one
  assert.equal(m.ipTimeline({ ip: IP, step: 7 }).step, v.step);
  // deterministic
  assert.deepEqual(m.ipTimeline({ ip: IP }), v);
});

test("ipTimeline: invalid, absent and net: sessions; ip|ua entities group under their address", () => {
  const m = M();
  for (const bad of ["1.2.3.4/32", "ip:203.0.113.150", "203.0.113.0/24", "999.1.1.1", "", "x"]) {
    assert.deepEqual(m.ipTimeline({ ip: bad }), { available: false, ip: null, reason: "invalid_ip" }, bad);
  }
  const a = m.ipTimeline({ ip: "192.0.2.254" });
  assert.equal(a.available, false);
  assert.equal(a.reason, "absent");
  const rows = [
    { sid: "a", kind: "ip", entity: "ip:10.0.0.1" }, { sid: "b", kind: "ip", entity: "ip:10.0.0.1|curl/8" },
    { sid: "c", kind: "net", entity: "net:10.0.0.0/24" }, { sid: "d", kind: "ip", entity: "ip:10.0.0.10" }, { sid: "e", kind: "user", entity: "user:x" },
  ];
  const idx = ipRowsIndex(rows);
  assert.deepEqual(idx.get("10.0.0.1"), [0, 1]);
  assert.deepEqual(idx.get("10.0.0.10"), [3]);
  assert.equal(idx.size, 2);
  // every session of the demo address is an ip: one
  const v = m.ipTimeline({ ip: IP });
  for (const sid of v.sessions.sid) assert.ok(m.rowBySid.get(sid).entity.startsWith(`ip:${IP}`));
});

test("ipTimeline fallback (a pre-v4 report): lower bounds from sessions, the coverage notes, no baseline", () => {
  const r = report();
  r.ips.version = 3;
  delete r.ips.timeline;
  delete r.ips.caps.timeline;
  for (const x of r.ips.rows) delete x.timeline;
  const m = new ReportModel(r, { runId: "v3" });
  const v = m.ipTimeline({ ip: IP });
  assert.equal(v.available, true);
  assert.equal(v.source, "sessions");
  assert.equal(v.lower_bound, true);
  assert.ok(v.notes.some((n) => n === "This report has no stored time lapse for this address (older report). Shown from sessions: status and WAF counts are lower bounds (\u2265)."), v.notes.join("\n"));
  const row = r.ips.rows.find((x) => x.ip === IP);
  assert.ok(sum(v.buckets.requests) <= row.requests);
  assert.ok(sum(v.buckets.s2xx) <= row.status["2xx"]);
  assert.equal(sum(v.buckets.started), v.sessions.total);
  const rows = tableRows(v);
  assert.ok(rows.length > 0 && rows.every((x) => x.requestsText.startsWith("\u2265")));
  assert.match(cursorText(v, rows[0].i), /UTC: \u2265[\d,]+ requests, \u2265[\d,]+ blocked, \d+ sessions? active$/);
  // the points cap: the note says how many addresses have none
  const r2 = report();
  const x2 = r2.ips.rows.find((x) => x.ip === IP);
  x2.timeline = null; x2.timeline_omitted = true;
  r2.ips.timeline.omitted_rows = 6; r2.ips.timeline.rows_total = 1240;
  const v2 = new ReportModel(r2).ipTimeline({ ip: IP });
  assert.equal(v2.source, "sessions");
  assert.ok(v2.notes.some((n) => n.startsWith("This report has no stored time lapse for this address (the cap of 40,000 stored points was reached: 6 of 1,240 addresses without one).")), v2.notes.join("\n"));
  assert.equal(v2.coverage.timeline_omitted, true);
  // detail off: the sessions lane shows flagged sessions only, the bars every session
  const r3 = report();
  delete r3.results;
  r3.ips.totals.baseline = null;
  const v3 = new ReportModel(r3).ipTimeline({ ip: IP });
  assert.equal(v3.source, "engine");
  assert.equal(v3.coverage.sessions, "anomalies");
  assert.ok(v3.notes.some((n) => /^The sessions lane shows flagged sessions only \(\d+ of \d+\); the bars include every session\.$/.test(n)));
  assert.ok(v3.notes.includes("Seen before: not compared (run without a baseline)."));
  assert.equal(v3.compared, false);
});

test("thin sessions, classification words, outcomes and the CSV (formula-escaped)", () => {
  const d = fromEngine({ timeline: { step: 3600, t0: 7200, nb: 3, rows: [[0, 1, 1, 1, 10, 2, 8, 0, 2, 0, 0, 0, 0, 0, 0, 3, 3, 2]], thin: [[7200, 3600, 2], [10800, 3600, 1]], tally_missing: 0 } });
  assert.deepEqual(d.cols.requests, [10, 0, 0]);
  assert.deepEqual(d.cols.tier_max, [3, -1, -1]);
  const th = thinOf(d);
  assert.deepEqual(th, { rows: 2, requests: 3, shown_in_buckets: true, buckets: [2, 1, 0] });
  // below an hour, thin requests are a note only
  const fine = fromEngine({ timeline: { step: 900, t0: 7200, nb: 8, rows: [], thin: [[7200, 3600, 2]] } });
  assert.equal(thinOf(fine).shown_in_buckets, false);
  assert.equal(fromEngine({ timeline: null }), null);
  assert.equal(fromEngine({ timeline: { step: 60, t0: 0, nb: 401, rows: [] } }), null, "over the bucket cap: refused");
  // unknown is always listed; AI wording is never attribution
  const unk = 1 << EXEC_BITS.indexOf("unknown"), scr = 1 << EXEC_BITS.indexOf("scripted");
  assert.equal(classText(3, scr | unk), "Attack tier (signals): High \u00b7 Execution: Scripted, Unknown");
  assert.equal(classText(-1, unk), "Execution: Unknown");
  assert.equal(classText(1, 1 << EXEC_BITS.indexOf("ai_suspected")), "Attack tier (signals): Low \u00b7 AI tooling: suspected (not attribution)");
  assert.equal(execNames(1 << EXEC_BITS.indexOf("ai_confirmed")).ai, "confirmed");
  assert.equal(classText(-1, 0), "");
  assert.deepEqual(outcomeByBucket([{ start: 0, outcome: "indicated" }, { start: 10, outcome: "attempted" }, { start: 70, outcome: "succeeded" }], 60, 0, 2), ["indicated", null]);
  // CSV: every column, the DDE-style note escaped, the file name safe. The payload is joined at
  // runtime so this file is not an antivirus trigger (APPINSPECT.md "AV / Defender hygiene").
  const dde = ["=cmd", "|' /C calc'", "!A0"].join("");
  const v = { available: true, ip: "2001:db8::1", nb: 1, t0: 0, step: 60, lower_bound: false,
    buckets: { started: [1], active: [1], anomalous: [0], requests: [5], blocked: [0], s2xx: [5], s3xx: [0], s4xx: [0], s5xx: [0], s_none: [0],
      waf_detect: [0], waf_challenge: [0], waf_log: [3], waf_allow: [0], max_sev: [0], tier_max: [0], exec_mask: [0], outcome: [null], new_resources: [0], notes: [[dde]] } };
  const csv = toCsv(v);
  const lines = csv.split("\r\n");
  assert.equal(lines[0], "Time (UTC),Bucket start (epoch s),Requests,Blocked,2xx (status-inferred),4xx,5xx,WAF actions,Sessions active,Classification,Outcome,Notes,3xx,No status,Sessions started,New resources");
  assert.ok(lines[1].includes(",'" + dde + ","), lines[1]);
  assert.match(lines[1], /log 3/);
  assert.match(lines[1], /Attack tier \(signals\): None/);
  assert.equal(csvName("demo", "2001:db8::1"), "demo.2001_db8__1.timelapse.csv");
  assert.equal(csvName("r/../x", "1.2.3.4"), "r..x.1.2.3.4.timelapse.csv");
  assert.ok(csv.endsWith("\r\n"));
});

test("notes wording and the registrations: VIEW_QUERIES and the engine's VIEW_METHODS", async () => {
  const n = tlNotes({ source: "engine", sessions: { n: 2000, total: 2400 }, coverage: { sessions: "results" }, thin: { requests: 7, shown_in_buckets: false },
    markers: [], markers_total: 0, resources: { source: "row", listed: ["contoso-fd"], more: 2 }, compared: true });
  assert.deepEqual(n, [
    "A session counts in the bucket it started in; a session can run up to 4 hours.",
    "The sessions lane shows the first 2,000 of 2,400 sessions; the bars include every one.",
    "7 requests in sessions with fewer than 3 requests are kept by hour only and are not split by status; they are not drawn at this bucket size.",
    "Azure resources (no times: the address is not an Assets column): contoso-fd and 2 more.",
  ]);
  const { VIEW_QUERIES } = await import("../src/ui/model/api.js");
  assert.ok(VIEW_QUERIES.includes("ipTimeline"));
  assert.match(readFileSync(join(HERE, "..", "src", "engine", "index.js"), "utf8"), /VIEW_METHODS = \[[^\]]*"ipRows", "ipTimeline"/);
});

test("ipTimeline markers: ES notable rule times from report.context, sorted (t, kind, label) and capped at 200", () => {
  const r = report();
  r.context = { version: 1, sources: {}, ips: { [IP]: { notables: { rules: [
    { rule: "r1", title: "Brute force =cmd", first: 1797238900, last: 1797239900, event_time: 1797239000 },
    { rule: "r2", title: "", first: 1797238900, last: 1797238900, event_time: 1797238900 },
  ] } } } };
  const v = new ReportModel(r).ipTimeline({ ip: IP });
  const es = v.markers.filter((m) => m.scope === "es");
  assert.deepEqual(es.map((m) => [m.t, m.kind, m.label]), [
    [1797238900, "es_first", "ES notable first: Brute force =cmd"], [1797238900, "es_first", "ES notable first: r2"],
    [1797238900, "es_last", "ES notable last: r2"], [1797239000, "es_event", "ES notable event: Brute force =cmd"],
    [1797239900, "es_last", "ES notable last: Brute force =cmd"]]);
  // a rule title is data: it reaches the CSV notes as text (a cell starting with "=" is escaped, see above)
  assert.match(toCsv(v), /ES notable first: Brute force =cmd/);
  for (let i = 1; i < v.markers.length; i++) {
    const a = v.markers[i - 1], b = v.markers[i];
    assert.ok(a.t < b.t || (a.t === b.t && (a.kind < b.kind || (a.kind === b.kind && a.label <= b.label))));
  }
  // over the cap: 200 shown of N, said in the notes
  r.context.ips[IP].notables.rules = Array.from({ length: 150 }, (_, i) => ({ rule: `r${i}`, title: `R${i}`, first: 1797238800 + i, last: 1797240000 + i }));
  const c = new ReportModel(r).ipTimeline({ ip: IP });
  assert.equal(c.markers.length, TL_CAPS.markers);
  assert.ok(c.markers_total > TL_CAPS.markers);
  assert.ok(c.notes.includes(`200 of ${c.markers_total} events shown.`));
});
