// 0.1.8 stage A: role quotas read from built-in endpoints (design 6.1, R16, R17), the job sizing
// table (6.2), and scrubText (7, R25).
import test from "node:test";
import assert from "node:assert/strict";
import { readQuota, jobSizing, roleQuota, parseMaxTime, quotaFacts, JOBS } from "../src/ingest/quota.js";
import { SplunkClient } from "../src/ingest/rest.js";
import { scrubText, hasAddress } from "../src/ingest/scrub.js";
import { startMock } from "./mock/mocksplunk.mjs";

const clientFor = (m) => new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 1, pollMs: 5, retries: 0 });
const MB = 2 ** 20;

async function quotaOf(o) {
  const m = await startMock({ events: 100, ...o });
  try { return await readQuota(clientFor(m)); } finally { await m.close(); }
}

test("readQuota: current-context and roles; the largest over the roles and their imported roles", async () => {
  const q = await quotaOf({ user: { name: "jane@example.com", roles: ["power", "custom"] },
    roles: { power: { srchDiskQuota: 500, srchJobsQuota: 10, imported_roles: ["user"] }, custom: { srchDiskQuota: 2000, srchJobsQuota: 2, cumulativeSrchJobsQuota: 6, srchMaxTime: "8h" },
             user: { srchDiskQuota: 100, srchJobsQuota: 3 } } });
  assert.deepEqual([q.source, q.diskMB, q.jobs, q.cumJobs, q.srchMaxTime], ["roles", 2000, 10, 6, 28800]);
  assert.ok(!JSON.stringify(q).includes("jane") && !JSON.stringify(q).includes("custom"), "no user or role name kept");
  // an imported role with a larger quota (imported_srchJobsQuota as Splunk reports it)
  const qi = await quotaOf({ user: { name: "x", roles: ["a"] }, roles: { a: { srchDiskQuota: 100, srchJobsQuota: 3, imported_srchJobsQuota: 12, imported_srchDiskQuota: 700 } } });
  assert.deepEqual([qi.diskMB, qi.jobs], [700, 12]);
});

test("readQuota: 403 on the roles falls back to the admin defaults for admin / sc_admin, else the user defaults", async () => {
  const a = await quotaOf({ roleRead: false, user: { name: "x", roles: ["sc_admin"] } });
  assert.deepEqual([a.source, a.diskMB, a.jobs], ["admin_default", 10000, 50]);
  const u = await quotaOf({ roleRead: false, user: { name: "x", roles: ["power", "wp_plain"] } });
  assert.deepEqual([u.source, u.diskMB, u.jobs], ["user_default", 100, 3]);
  const f = await quotaOf({ contextFail: true });
  assert.deepEqual([f.source, f.diskMB, f.jobs], ["user_default", 100, 3]);
});

test("readQuota: 0 or a negative value is unlimited (the admin default); numbers are clamped", () => {
  assert.deepEqual([roleQuota({ srchDiskQuota: 0, srchJobsQuota: -1 }).disk, roleQuota({ srchDiskQuota: 0, srchJobsQuota: -1 }).jobs], [10000, 50]);
  assert.equal(roleQuota({ srchDiskQuota: "1e12", srchJobsQuota: "999999" }).disk, 1e7);
  assert.equal(roleQuota({ srchJobsQuota: "999999" }).jobs, 1e4);
  assert.equal(roleQuota({ srchDiskQuota: "abc" }).disk, null);
  // a role that imports none: Splunk reports imported_ values of 0 (docker 10.6), not "unlimited"
  const plain = roleQuota({ srchDiskQuota: 100, srchJobsQuota: 3, imported_srchDiskQuota: 0, imported_srchJobsQuota: 0, cumulativeSrchJobsQuota: 0, imported_roles: [] });
  assert.deepEqual([plain.disk, plain.jobs, plain.cum], [100, 3, null]);
  assert.deepEqual([parseMaxTime("100s"), parseMaxTime("10m"), parseMaxTime("1d"), parseMaxTime(0), parseMaxTime("8w"), parseMaxTime(""), parseMaxTime(90)], [100, 600, 86400, null, null, null, 90]);
});

test("readQuota: running searches and the disk of the user's own jobs are subtracted; other owners ignored", async () => {
  const q = await quotaOf({ user: { name: "jane@example.com", roles: ["user"] },
    otherJobs: [{ owner: "jane@example.com", running: true, diskMB: 30 }, { owner: "jane@example.com", running: false, diskMB: 10 }, { owner: "bob", running: true, diskMB: 900 }] });
  assert.equal(q.running, 1);
  assert.equal(q.usedMB, 40);
  const s = jobSizing(q, { purpose: "baseline" });
  // jobs 3 - running 1 - reserved 1 = 1
  assert.equal(s.concurrency, 1);
  assert.equal(s.sliceRows, Math.floor(0.8 * 60 * MB / 600));
});

test("jobSizing: the table for user, power and admin, and for measured bytes per row", () => {
  const Q = (diskMB, jobs, o = {}) => ({ source: "roles", diskMB, jobs, running: 0, usedMB: 0, cumJobs: null, srchMaxTime: null, ...o });
  const hold = Math.floor(JOBS.SLICE_HOLD_BYTES / 600);
  const rows = (q, o) => { const s = jobSizing(q, o); return [s.concurrency, s.sliceRows]; };
  assert.deepEqual(rows(Q(100, 3)), [2, Math.floor(0.8 * 100 * MB / 2 / 600)]);          // about 66k rows a slice
  assert.deepEqual(rows(Q(500, 10)), [4, hold]);
  assert.deepEqual(rows(Q(10000, 50)), [4, hold]);
  assert.deepEqual(rows(Q(10000, 50, { cumJobs: 2 })), [2, hold], "a cumulative quota caps C");
  assert.deepEqual(rows(Q(10000, 50), { bytesPerRow: 1200 }), [4, Math.floor(JOBS.SLICE_HOLD_BYTES / 1200)]);
  assert.deepEqual(rows(Q(100, 3), { diskBytesPerRow: 1200 }), [2, Math.floor(0.8 * 100 * MB / 2 / 1200)]);
  assert.deepEqual(rows(Q(10000, 50), { purpose: "live" }), [4, 100000], "the live default is smaller");
  assert.deepEqual(rows(Q(10000, 50, { srchMaxTime: 60 }), { rowsPerSec: 1000 }), [4, 30000], "half of srchMaxTime at the measured rate");
  assert.deepEqual(rows(Q(1, 1)), [1, JOBS.MIN_SLICE_ROWS], "never below MIN_SLICE_ROWS");
  // max_count: far above a slice, at most what the disk share allows (R13)
  const u = jobSizing(Q(100, 3));
  assert.ok(u.maxCount > u.sliceRows && u.maxCount <= Math.floor(0.8 * 100 * MB / 2 / 600) + u.sliceRows, String(u.maxCount));
  const a = jobSizing(Q(10000, 50));
  assert.equal(a.maxCount, 10 * a.sliceRows);
  assert.deepEqual(Object.keys(quotaFacts(Q(100, 3), u)).sort(), ["concurrency", "diskMB", "jobs", "running", "sliceRows", "source", "usedMB"]);
});

test("scrubText: IPv4, IPv6 (compressed, mapped, zone, bracketed with a port), cidrmatch and TERM arguments; times are kept", () => {
  const cases = [
    ["peer 10.0.0.5 failed", "peer [address] failed"],
    ["[idx-10.0.0.5] search", "[idx-[address]] search"],
    ["from 198.51.100.7:8089/x", "from [address]/x"],
    ["net 203.0.113.0/24 ok", "net [address] ok"],
    ["v6 2001:db8::17 end", "v6 [address] end"],
    ["v6 [2001:db8::17]:8089 end", "v6 [address] end"],
    ["mapped ::ffff:192.0.2.1 end", "mapped [address] end"],
    ["zone fe80::1%eth0 end", "zone [address] end"],
    ["full 2001:0db8:0000:0000:0000:ff00:0042:8329", "full [address]"],
    ['where cidrmatch("192.0.2.0/24", ip)', 'where cidrmatch("[address]", ip)'],
    ["TERM(192.0.2.9) OR x", "TERM([address]) OR x"],
    // review F2: an address glued to a name (letter, digit or underscore around it)
    ["peer_10.0.0.5 failed", "peer_[address] failed"],
    ["host10.0.0.5", "host[address]"],
    ["10.0.0.5_idx down", "[address]_idx down"],
    ["version 1.2.3.4.5 and 1234.1.1.1", "version 1.2.3.4.5 and 1234.1.1.1"],
    ["at 12:30:05 and 2027-01-01T00:00:00", "at 12:30:05 and 2027-01-01T00:00:00"],
    ["version 10.6.2.5 of Splunk", "version [address] of Splunk"],
  ];
  for (const [i, o] of cases) assert.equal(scrubText(i), o, i);
  const html = scrubText("<!DOCTYPE html><html><body><h1>502 Bad Gateway</h1><p>upstream 10.1.2.3 " + "x".repeat(300) + "</p></body></html>");
  assert.ok(html.length <= 163 && !hasAddress(html) && html.startsWith("502 Bad Gateway"), html);
  assert.equal(hasAddress("no address here 12:00"), false);
  assert.equal(hasAddress("a 2001:db8::1"), true);
  for (const t of ["peer_10.0.0.5", "host10.0.0.5", "10.0.0.5_idx"]) assert.equal(hasAddress(t), true, t);
});
