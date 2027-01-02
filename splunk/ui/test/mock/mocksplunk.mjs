// Mock splunkd for the 0.1.8 job path (design 11.4; ported from the P4 prototype). It serves the
// endpoints the page uses from a streamed synthetic week: nothing is stored, every IR row is made
// when it is sent, so 10M or 50M records cost no disk.
//
//   search/v2/jobs/export, search/jobs (POST with id and max_count), search/jobs/<sid> (GET,
//   DELETE), search/jobs/<sid>/control (touch, finalize, cancel), search/v2/jobs/<sid>/results,
//   authentication/current-context, authorization/roles/<role>, servicesNS/<user>/-/search/jobs
//
// Model of the week: E census events over [t0, t0 + days * 86400), hourly counts with a diurnal
// shape (peak hour about 3x the mean). Event i of hour h has _time h + (i + 0.5) * 3600 / c(h); it
// holds k records (Event Hub bundling); record j's time (f00) is the event time minus a
// deterministic 0..skewMax s skew. Row bytes come from template rows of the demo IR
// (docs/demo/data/live.wpir.csv.gz, webprint synth seed 7), f00 rewritten.
//
// Quotas (Splunk semantics, R17): srchDiskQuota is per USER over all of the user's live jobs
// (the sum of their result bytes so far; a running job is auto-finalized when the sum goes over,
// a dispatch is refused while it is over, with Splunk's message); srchJobsQuota is per user
// (running jobs; `jobsMode` "429" refuses, "queue" leaves the new job QUEUED until a slot frees).
// Faults: 408 at dispatch and on pages, resets mid-body, stalls past the idle guard, a 429/503
// storm, stalled jobs, ttl expiry, max_count truncation, a slow census (export silent until done).
//
// Accounting: every IR row sent is marked in a bitmap (global row id), so re-sent rows count as
// duplicates (bytes and rows); jobs left alive at the end are listed by leftJobs().
import http from "node:http";
import fs from "node:fs";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const HOUR = 3600;
export const IR_HEADER = "cat," + Array.from({ length: 30 }, (_, i) => "f" + String(i).padStart(2, "0")).join(",");
export const END_ROW = "~end" + ",".repeat(30) + "c261455@aeb3d58b7298";
export const DEMO_IR = fileURLToPath(new URL("../../../../docs/demo/data/live.wpir.csv.gz", import.meta.url));

function h32(x) { x = Math.imul(x ^ (x >>> 16), 0x85ebca6b); x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35); return (x ^ (x >>> 16)) >>> 0; }

/** template rows split around f00: [cat, rest-after-f00] (web categories only) */
export function loadTemplate(path = DEMO_IR, n = 4000) {
  let text = fs.readFileSync(path);
  if (path.endsWith(".gz")) text = zlib.gunzipSync(text);
  const lines = text.toString("utf8").split("\n");
  const out = [];
  const step = Math.max(1, Math.floor(lines.length / (n * 1.5)));
  for (let i = 2; i < lines.length - 1 && out.length < n; i += step) {
    const l = lines[i];
    if (!l || l.startsWith("~end") || l.startsWith("#")) continue;
    const c1 = l.indexOf(","), c2 = l.indexOf(",", c1 + 1);
    const cat = l.slice(0, c1);
    if (!["afd", "waf", "apim", "app"].includes(cat)) continue;
    out.push([cat, l.slice(c2)]);
  }
  return out;
}

// 0.1.9 stage B: the join reference of a template row (afd and waf: trackingreference f02,
// apim: correlationid f24), so a Week with uniqueRefs makes it unique per event (the template
// rows otherwise repeat their references all week, which the sliced build's join-span guard
// sees as one reference recurring: the one-shot fallback)
const REF_FIELD = { afd: 2, waf: 2, apim: 24 };
function refCut(cat, rest) {
  const want = REF_FIELD[cat];
  if (want === undefined) return -1;
  // rest = "," f01 "," f02 ...: the end of field `want` (before a closing quote)
  let f = 0, i = 0, q = false;
  for (; i < rest.length; i++) {
    const ch = rest[i];
    if (q) { if (ch === '"') { if (rest[i + 1] === '"') i++; else q = false; } continue; }
    if (ch === '"') { q = true; continue; }
    if (ch === ",") { if (f === want) return rest[i - 1] === '"' ? i - 1 : i; f++; }
  }
  return f === want ? (rest.endsWith('"') ? rest.length - 1 : rest.length) : -1;
}

export class Week {
  constructor({ t0 = Date.UTC(2026, 11, 7) / 1000, days = 7, events = 1_000_000, k = 1, template = null, templateRows = 4000, peak = 3, skewMax = 120, burstS = HOUR, uniqueRefs = false } = {}) {
    this.t0 = t0; this.days = days; this.k = k; this.events = events; this.skewMax = skewMax;
    this.uniqueRefs = uniqueRefs;
    // burstS < 3600: every hour's events fall in its first burstS seconds (R8: a sub-hour census)
    this.span = Math.max(1, Math.min(HOUR, burstS));
    this.hours = days * 24;
    const w = [];
    for (let h = 0; h < this.hours; h++) {
      const hod = h % 24, dow = new Date((t0 + h * HOUR) * 1000).getUTCDay();
      w.push((0.25 + Math.exp(-((hod - 14) ** 2) / (2 * 3.2 ** 2)) * (peak - 0.25) * 1.2) * (dow === 0 || dow === 6 ? 0.7 : 1));
    }
    const sw = w.reduce((a, b) => a + b, 0);
    this.count = w.map((x) => Math.round((x / sw) * events));
    this.rowStart = new Float64Array(this.hours + 1);
    for (let h = 0; h < this.hours; h++) this.rowStart[h + 1] = this.rowStart[h] + this.count[h] * k;
    this.totalRows = this.rowStart[this.hours];
    this.tpl = Array.isArray(template) ? template : loadTemplate(template || DEMO_IR, templateRows);
    // a reference is made unique by a suffix only where the row has one
    this.cuts = this.tpl.map(([c, r]) => {
      const out = [];
      const k = refCut(c, r);
      if (k > 0 && r[k - 1] !== ",") out.push(k);
      // an APIM row's tracking reference is its X-Azure-Ref header
      const m = c === "apim" ? /""X-Azure-Ref"",""([^"]+)/i.exec(r) : null;
      if (m) out.push(m.index + m[0].length);
      return out.sort((x, y) => x - y);
    });
    this.avgBytes = this.tpl.reduce((n, [c, r]) => n + c.length + 1 + 28 + r.length + 1, 0) / this.tpl.length;
  }
  census(a, b) {
    const out = [];
    for (let h = 0; h < this.hours; h++) { const t = this.t0 + h * HOUR; if (t >= a && t < b && this.count[h] > 0) out.push([t, this.count[h]]); }
    return out;
  }
  evTime(h, i) { return this.t0 + h * HOUR + ((i + 0.5) * this.span) / this.count[h]; }
  /** events per 900 s bin of [a, b) (the 15 min census) */
  fineCensus(a, b) {
    const out = [];
    for (let h = 0; h < this.hours; h++) {
      const hs = this.t0 + h * HOUR;
      if (hs + HOUR <= a || hs >= b || !this.count[h]) continue;
      for (let q = 0; q < 4; q++) {
        const x = hs + q * 900;
        if (x < a || x >= b) continue;
        const [i0, i1] = this.evRange(h, x, x + 900);
        if (i1 > i0) out.push([x, i1 - i0]);
      }
    }
    return out;
  }
  evRange(h, a, b) {
    const c = this.count[h], hs = this.t0 + h * HOUR;
    if (!c) return [0, 0];
    const lo = Math.max(0, Math.ceil(((a - hs) * c) / this.span - 0.5));
    const hi = Math.min(c, Math.ceil(((b - hs) * c) / this.span - 0.5));
    return hi > lo ? [lo, hi] : [0, 0];
  }
  /** segments of a search over [a, b), newest first (Splunk's reverse time order) */
  segments(a, b) {
    const segs = [];
    let rows = 0;
    for (let h = this.hours - 1; h >= 0; h--) {
      const hs = this.t0 + h * HOUR;
      if (hs >= b || hs + HOUR <= a) continue;
      const [i0, i1] = this.evRange(h, a, b);
      if (i1 > i0) { segs.push({ h, i0, i1, r0: rows }); rows += (i1 - i0) * this.k; }
    }
    return { segs, rows };
  }
  row(h, i, j) {
    const gid = this.rowStart[h] + i * this.k + j;
    const te = this.evTime(h, i);
    const x = h32((gid % 4294967296) ^ 0x2545f491);
    const tr = te - (x % (this.skewMax * 1000 + 1)) / 1000;
    // aliasRefs (0.1.9 tests): gid → an earlier gid whose row (template and reference) this
    // event repeats at its own time
    const u = this.aliasRefs?.get(gid) ?? gid;
    const ti = h32((u % 4294967296) ^ 0x9e3779b9) % this.tpl.length;
    const [cat, r0] = this.tpl[ti];
    let rest = r0;
    if (this.uniqueRefs) {
      const cs = this.cuts[ti];
      for (let q = cs.length - 1; q >= 0; q--) rest = rest.slice(0, cs[q]) + "-u" + u + rest.slice(cs[q]);
    }
    const iso = new Date(Math.floor(tr * 1000)).toISOString();
    return { gid, text: cat + "," + iso.slice(0, 23) + "0000Z" + rest, tr, te };
  }
  *rows(segs, r0, r1) {
    let s = 0;
    while (s < segs.length && segs[s].r0 + (segs[s].i1 - segs[s].i0) * this.k <= r0) s++;
    for (let r = r0; r < r1 && s < segs.length; ) {
      const g = segs[s], n = (g.i1 - g.i0) * this.k;
      const off = r - g.r0;
      if (off >= n) { s++; continue; }
      const ev = g.i1 - 1 - Math.floor(off / this.k), j = off % this.k;
      yield { h: g.h, ...this.row(g.h, ev, j) };
      r++;
    }
  }
  /** the kept set of a fetch: rows of events in [ea, eb) whose record time is in [wa, wb) */
  expected(ea, eb, wa, wb) {
    const { segs, rows } = this.segments(ea, eb);
    let n = 0;
    for (const r of this.rows(segs, 0, rows)) { const ms = Math.floor(r.tr * 1000); if (ms >= wa * 1000 && ms < wb * 1000) n++; }
    return n;
  }
}

const DISK_MSG = (mb) => `This search could not be dispatched because the role-based disk usage quota of search artifacts for user "[user]" has been reached (usage=${mb}MB, quota=${mb}MB). Use the Job Manager to delete some of your search artifacts, or ask your Splunk administrator to increase the disk quota of your role.`;
const JOBS_MSG = "Search not executed: The maximum number of concurrent historical searches for this user based on their role quota has been reached.";

/**
 * o: Week options, plus
 *   user: {name, roles}, roles: {name: {srchDiskQuota, srchJobsQuota, cumulativeSrchJobsQuota, imported_roles}},
 *   roleRead: false → 403 on authorization/roles (a non-admin), contextFail: true → 500 on current-context
 *   jobsMode: "429" | "queue"; jobRate: rows a second a job scans; dispatchDelayMs
 *   faults: {d408: p, p408: p, reset: p, stall: p (ms stallMs), storm: [fromMs, toMs] (Retry-After stormRetryAfter, "2"), stallJobs: n, kill: n (a job
 *     removed after 60 % of its pages), peerMsg: text}
 *   ttlScale: mock seconds per ttl second (tests shrink ttl), otherJobs: [{owner, running, diskMB}]
 *   censusDelayMs: export of the census silent this long (R21)
 */
export function startMock(o = {}) {
  const week = o.week || new Week(o);
  const cfg = {
    jobRate: 2_000_000, dispatchDelayMs: 20, jobsMode: "429", idleCutMs: 30_000, ttlScale: 1, censusDelayMs: 0,
    user: { name: "analyst@example.com", roles: ["user"] },
    roles: { admin: { srchDiskQuota: 10000, srchJobsQuota: 50, cumulativeSrchJobsQuota: 200, imported_roles: ["power", "user"] },
             power: { srchDiskQuota: 500, srchJobsQuota: 10, imported_roles: ["user"] },
             user: { srchDiskQuota: 100, srchJobsQuota: 3 } },
    roleRead: true, contextFail: false, faults: {}, otherJobs: [], seed: 12345, maxPage: 50000, ...o,
  };
  const F = cfg.faults;
  const stats = { dispatched: 0, dispatchedIr: 0, jobs: 0, exports: 0, refused429: 0, refused503: 0, refusedDisk: 0, refused408: 0, finalized: 0,
    truncated: 0, resetsInjected: 0, stallsInjected: 0, pages: 0, page408: 0, irBytesSent: 0, irRowsSent: 0, dupBytes: 0, dupRows: 0,
    peakRunning: 0, peakDiskMB: 0, deletes: 0, touches: 0, cancels: 0, expired: 0, queuedMax: 0, alreadyExists: 0, requests: 0,
    reqLog: [], sids: [] };
  const sent = new Uint8Array(Math.ceil(week.totalRows / 8) + 1);
  const jobs = new Map();
  let sidN = 0, rnd = h32(cfg.seed);
  const rand = () => { rnd = h32(rnd + 0x6d2b79f5); return rnd / 4294967296; };
  const now = () => Date.now();
  const inStorm = () => Array.isArray(F.storm) && now() >= F.storm[0] && now() < F.storm[1];
  const kindOf = (s) => (/webprint_ir_web/.test(s) ? "ir_web" : /webprint_ir_extras/.test(s) ? "ir_extras" : /webprint_extras_census/.test(s) ? "xcensus"
    : /webprint_census/.test(s) ? "census" : /span=15m/.test(s) ? "fcensus" : /webprint_skew/.test(s) ? "skew"
    : /webprint_extra_terms/.test(s) && /streamstats count as wp_ev/.test(s) ? "kxprobe" : /streamstats count as wp_ev/.test(s) ? "kprobe" : "other");
  // the SPL window clause (0.1.8): records whose time is outside [wa, wb) stay in Splunk. A
  // record lies up to skewMax before its event, so the events of [wa, wb + skewMax] are sent (a
  // superset the parser narrows, as the real clause is for non-UTC time forms)
  const narrow = (s, a, b) => {
    const m = /wp_w>=(-?\d+) AND wp_w<(-?\d+)/.exec(s);
    if (!m) return [a, b];
    stats.pushdown = (stats.pushdown || 0) + 1;
    return [Math.max(a, Number(m[1])), Math.max(Math.max(a, Number(m[1])), Math.min(b, Number(m[2]) + week.skewMax + 1))];
  };

  // ---- job model: scanned rows grow at jobRate; the result is the newest rows (reverse time)
  const live = () => [...jobs.values()].filter((j) => !j.deleted && !j.expired);
  const scanned = (j) => (j.kind !== "ir_web" ? 0 : Math.min(j.cap, Math.max(0, Math.floor(((Math.min(now(), j.stallAt ?? Infinity) - j.startAt) / 1000) * cfg.jobRate))));
  const isDone = (j) => j.finalized || (j.startAt !== null && !j.stalled && scanned(j) >= j.cap) || (j.kind !== "ir_web" && j.startAt !== null && now() >= j.startAt + cfg.dispatchDelayMs);
  const resultRows = (j) => (j.kind !== "ir_web" ? 0 : j.finalized ? j.finalRows : scanned(j));
  const diskBytes = (j) => resultRows(j) * week.avgBytes + (j.kind === "ir_web" ? 0 : 200);
  const userDiskMB = () => live().reduce((n, j) => n + diskBytes(j), 0) / 2 ** 20 + cfg.otherJobs.reduce((n, x) => n + (x.owner === cfg.user.name ? x.diskMB || 0 : 0), 0);
  let exportsRunning = 0;
  const running = () => live().filter((j) => j.startAt !== null && !isDone(j)).length + exportsRunning;
  const userQuota = () => {
    let disk = 0, jq = 0;
    const seen = new Set();
    const walk = (r, d) => { if (seen.has(r) || d > 8) return; seen.add(r); const q = cfg.roles[r]; if (!q) return; disk = Math.max(disk, q.srchDiskQuota || 0); jq = Math.max(jq, q.srchJobsQuota || 0); for (const x of q.imported_roles || []) walk(x, d + 1); };
    for (const r of cfg.user.roles) walk(r, 0);
    return { diskMB: disk || 100, jobs: jq || 3 };
  };
  function tick() {
    const q = userQuota();
    const t = now();
    // ttl expiry (no GET, touch or page within ttl)
    for (const j of live()) {
      if (t - j.lastTouch > j.ttl * 1000 * cfg.ttlScale) { j.expired = true; stats.expired++; }
      else if (j.autoCancel > 0 && !isDone(j) && t - j.lastTouch > j.autoCancel * 1000 * cfg.ttlScale) { j.expired = true; stats.expired++; }
    }
    // a queued job starts when a slot frees
    for (const j of live()) if (j.startAt === null && running() < q.jobs) j.startAt = t;
    // the per-user disk quota: a running job is auto-finalized while the sum is over
    const mb = userDiskMB();
    stats.peakDiskMB = Math.max(stats.peakDiskMB, mb);
    if (mb > q.diskMB) {
      for (const j of live()) {
        if (j.kind === "ir_web" && j.startAt !== null && !isDone(j)) {
          j.finalRows = Math.floor(scanned(j) / week.k) * week.k;
          j.finalized = true; j.finalMsg = "Search auto-finalized after disk usage limit reached."; stats.finalized++;
        }
      }
    }
    stats.peakRunning = Math.max(stats.peakRunning, running());
    stats.queuedMax = Math.max(stats.queuedMax, live().filter((j) => j.startAt === null).length);
  }
  const ticker = setInterval(tick, 50);
  ticker.unref?.();

  function mark(gid, bytes) {
    const i = Math.floor(gid / 8), b = 1 << (gid % 8);
    if (sent[i] & b) { stats.dupBytes += bytes; stats.dupRows++; } else sent[i] |= b;
    stats.irBytesSent += bytes; stats.irRowsSent++;
  }
  function smallCsv(kind, a, b) {
    if (kind === "census") return "t,count\n" + week.census(Math.floor(a / HOUR) * HOUR, b).map(([t, c]) => `${t},${c}`).join("\n") + "\n";
    if (kind === "xcensus") return "t,count\n";
    if (kind === "fcensus") return "t,count\n" + week.fineCensus(a, b).map(([t, c]) => `${t},${c}`).join("\n") + "\n";
    if (kind === "kxprobe") return `records,events\n${Math.round(2000 * (cfg.kxprobeK ?? 1))},2000\n`;
    if (kind === "skew") return "count,p01,p99,max,min\n5000,-118,-1,0,-120\n";
    if (kind === "kprobe") return `records,events\n${Math.round(2000 * (cfg.kprobeK ?? week.k))},2000\n`;
    return "\n";
  }
  const json = (res, code, body, headers = {}) => { res.writeHead(code, { "content-type": "application/json", ...headers }); res.end(JSON.stringify(body)); };
  const refuse = (res, code, text, headers = {}) => json(res, code, { messages: [{ type: "ERROR", text }] }, headers);
  function form(req) {
    return new Promise((resolve) => { let s = ""; req.on("data", (c) => { s += c; }); req.on("end", () => resolve(new URLSearchParams(s))); });
  }
  const num = (x, d) => (x === null || x === undefined || x === "" ? d : Number(x));

  async function writeRows(res, segs, r0, r1, { withHeader = true, withEnd = false, cutAt = -1, stallAt = -1 } = {}) {
    let buf = withHeader ? IR_HEADER + "\n" : "";
    const flush = async () => {
      if (!buf) return !res.destroyed;
      const chunk = buf; buf = "";
      if (!res.write(chunk)) {
        await new Promise((r) => {
          const done = () => { res.off("drain", done); res.off("close", done); r(); };
          res.on("drain", done); res.on("close", done);
        });
      }
      return !res.destroyed;
    };
    let n = 0;
    for (const row of week.rows(segs, r0, r1)) {
      if (res.destroyed) return false;
      const line = row.text + "\n";
      if (n === cutAt) { buf += line.slice(0, Math.floor(line.length / 2)); await flush(); stats.resetsInjected++; res.socket?.destroy(); return false; }
      if (n === stallAt) { await flush(); stats.stallsInjected++; await new Promise((r) => setTimeout(r, F.stallMs ?? 40000)); if (res.destroyed) return false; }
      buf += line;
      mark(row.gid, line.length);
      n++;
      if (buf.length >= 256 << 10) if (!(await flush())) return false;
    }
    if (withEnd) buf += END_ROW + "\n";
    await flush();
    res.end();
    return true;
  }

  function status(j) {
    const done = isDone(j);
    const queued = j.startAt === null;
    const rr = resultRows(j);
    const total = j.kind === "ir_web" ? (done ? Math.min(rr + (j.finalized ? 0 : 1), j.maxCount ?? Infinity) : 0) : (j.text.split("\n").length - 2);
    const prog = queued ? 0 : done ? 1 : j.stalled ? 0.1 : Math.min(0.99, scanned(j) / Math.max(1, j.cap));
    const msgs = [];
    if (j.finalized && done) msgs.push({ type: "WARN", text: (F.peerMsg ? F.peerMsg + " " : "") + j.finalMsg });
    return { sid: j.sid, dispatchState: queued ? "QUEUED" : done ? "DONE" : j.stalled ? "RUNNING" : "RUNNING", isDone: done, isFailed: false,
      isFinalized: !!(done && j.finalized), doneProgress: prog, scanCount: j.stalled ? 7 : scanned(j), eventCount: Math.round(scanned(j) / (week.k || 1)),
      resultCount: done ? total : 0, diskUsage: Math.round(diskBytes(j)), messages: msgs };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url, "http://x");
      if (u.pathname !== "/__stats") stats.requests++;
      const m = /\/servicesNS\/([^/]+)\/([^/]+)\/(.*)$/.exec(u.pathname) || /\/services\/(.*)$/.exec(u.pathname);
      if (u.pathname === "/__stats") return json(res, 200, { ...stats, reqLog: undefined, sids: undefined, left: live().map((j) => j.sid), avgBytes: week.avgBytes, totalRows: week.totalRows });
      if (!m) { res.writeHead(404); res.end("{}"); return; }
      const path = m.length === 4 ? m[3] : m[1];
      const nsUser = m.length === 4 ? decodeURIComponent(m[1]) : "-";
      stats.reqLog.push([now(), req.method, path.startsWith("search/") ? path.replace(/\/[^/]*webprint_ir[^/]*/, "/<sid>").replace(/\/mock_\d+/, "/<sid>") : path]);
      if (stats.reqLog.length > 20000) stats.reqLog.splice(0, 10000);
      if (inStorm() && (req.method === "POST" || path.includes("results"))) { stats.refused429++; return refuse(res, 429, JOBS_MSG, { "retry-after": String(F.stormRetryAfter ?? "2") }); }
      if (path === "authentication/current-context") {
        if (cfg.contextFail) return refuse(res, 500, "internal error");
        return json(res, 200, { entry: [{ content: { username: cfg.user.name, roles: cfg.user.roles, realname: "Secret Name", email: "secret@example.com" } }] });
      }
      // 0.1.9 (R15): the app's macros (cfg.macros: {name: definition}; macrosRead: false → 403)
      if (req.method === "GET" && (path === "data/macros" || path === "configs/conf-macros")) {
        stats.macroReads = (stats.macroReads || 0) + 1;
        if (cfg.macrosRead === false || (path === "data/macros" && cfg.macrosRead === "conf")) return refuse(res, 403, "You (user=[user]) do not have permission to perform this operation.");
        const ms = cfg.macros || { webprint_index: "index=main", webprint_ir_web: "`webprint_index` sourcetype=azure" };
        return json(res, 200, { entry: Object.entries(ms).map(([name, definition]) => ({ name, content: { definition, args: "" } })) });
      }
      const mdef = /^data\/macros\/([^/]+)$/.exec(path);
      if (req.method === "GET" && mdef) {
        const n = decodeURIComponent(mdef[1]), all = { ...(cfg.macros || {}), ...(cfg.otherMacros || {}) };
        if (cfg.macrosRead === false) return refuse(res, 403, "You (user=[user]) do not have permission to perform this operation.");
        if (!(n in all)) return refuse(res, 404, "Could not find object");
        return json(res, 200, { entry: [{ name: n, content: { definition: all[n], args: "" } }] });
      }
      let mm = /^authorization\/roles\/([^/]+)$/.exec(path);
      if (mm) {
        if (!cfg.roleRead) return refuse(res, 403, "You (user=[user]) do not have permission to perform this operation (requires capability: list_roles).");
        const r = cfg.roles[decodeURIComponent(mm[1])];
        if (!r) return refuse(res, 404, "Could not find object");
        return json(res, 200, { entry: [{ name: decodeURIComponent(mm[1]), content: { ...r } }] });
      }
      if (req.method === "GET" && path === "search/jobs") {
        // the listing: an admin sees everyone's jobs (other owners are in the reply)
        const entries = [...live().map((j) => ({ name: j.sid, acl: { owner: cfg.user.name }, author: cfg.user.name, content: status(j) })),
          ...cfg.otherJobs.map((x, i) => ({ name: `other_${i}`, acl: { owner: x.owner }, author: x.owner,
            content: { isDone: !x.running, dispatchState: x.running ? "RUNNING" : "DONE", diskUsage: Math.round((x.diskMB || 0) * 2 ** 20), sid: `other_${i}` } }))];
        void nsUser;
        return json(res, 200, { entry: entries });
      }
      if (req.method === "POST" && path === "search/v2/jobs/export") {
        const f = await form(req);
        const s = f.get("search") || "", kind = kindOf(s);
        const a = num(f.get("earliest_time"), week.t0), b = num(f.get("latest_time"), week.t0 + week.hours * HOUR);
        stats.dispatched++; stats.exports++;
        if (kind !== "ir_web") {
          const body = kind === "ir_extras" ? IR_HEADER + "\n" + END_ROW + "\n" : smallCsv(kind, a, b);
          res.writeHead(200, { "content-type": "text/csv" });
          if (kind === "census" && cfg.censusDelayMs > 0) {
            // a reporting search: headers, then nothing until it is done (R21)
            res.flushHeaders();
            await new Promise((r) => setTimeout(r, cfg.censusDelayMs));
            if (res.destroyed) return;
          }
          res.end(body); return;
        }
        // an export is a search too: it takes a slot of srchJobsQuota (refused when full)
        const q = userQuota();
        if (running() >= q.jobs) { stats.refused429++; return refuse(res, 429, JOBS_MSG, { "retry-after": "1" }); }
        const { segs, rows } = week.segments(...narrow(s, a, b));
        res.writeHead(200, { "content-type": "text/csv" });
        res.flushHeaders();
        exportsRunning++;
        try {
          // the IR search ends in table | append: nothing is sent until it is done; a proxy that
          // cuts responses silent for idleCutMs drops it (P4 injection i)
          const wait = (rows / cfg.jobRate) * 1000;
          if (cfg.exportIdleCut && wait > cfg.idleCutMs) { await new Promise((r) => setTimeout(r, cfg.idleCutMs)); stats.idleCuts = (stats.idleCuts || 0) + 1; res.socket?.destroy(); return; }
          await new Promise((r) => setTimeout(r, wait));
          const cut = F.reset && rand() < F.reset ? Math.floor(rand() * rows) : -1;
          await writeRows(res, segs, 0, rows, { withEnd: true, cutAt: cut });
        } finally { exportsRunning--; }
        return;
      }
      if (req.method === "POST" && path === "search/jobs") {
        const f = await form(req);
        const s = f.get("search") || "", kind = kindOf(s);
        const a = num(f.get("earliest_time"), week.t0), b = num(f.get("latest_time"), week.t0 + week.hours * HOUR);
        const want = f.get("id");
        if (want && jobs.has(want)) { stats.alreadyExists++; return refuse(res, 400, `Search id "${want}" already exists.`); }
        if (F.d408 && rand() < F.d408) {
          stats.refused408++;
          // a proxy timed out the request: half the time after the job was made (a lost reply)
          if (rand() < 0.5) { /* fall through to create, then answer 408 */ } else { res.writeHead(408); res.end("Request Timeout"); return; }
          f.set("__lost", "1");
        }
        const q = userQuota();
        if (userDiskMB() >= q.diskMB) { stats.refusedDisk++; return refuse(res, 503, DISK_MSG(q.diskMB)); }
        const isRunningFull = running() >= q.jobs;
        if (isRunningFull && cfg.jobsMode === "429") {
          const code = rand() < 0.7 ? 429 : 503;
          if (code === 429) stats.refused429++; else stats.refused503++;
          return refuse(res, code, code === 429 ? JOBS_MSG : "Service temporarily unavailable: search head busy", code === 429 ? { "retry-after": "1" } : {});
        }
        stats.dispatched++; stats.jobs++;
        if (kind === "ir_web" || kind === "ir_extras") stats.dispatchedIr++;
        const sid = want && /^[A-Za-z0-9_.-]{1,128}$/.test(want) ? want : `mock_${++sidN}`;
        stats.sids.push(sid);
        const j = { sid, kind, a, b, created: now(), startAt: isRunningFull ? null : now(), deleted: false, expired: false, finalized: false,
          autoCancel: Number(f.get("auto_cancel") || 0), ttl: Number(f.get("ttl") || 600), maxCount: num(f.get("max_count"), null), lastTouch: now() };
        if (kind === "ir_web") {
          const { segs, rows } = week.segments(...narrow(s, a, b));
          j.segs = segs; j.rows = rows;
          j.cap = j.maxCount !== null ? Math.min(rows, j.maxCount) : rows;
          if (j.maxCount !== null && rows > j.maxCount) stats.truncated++;
          if (F.stallJobs > 0) { F.stallJobs--; j.stalled = true; j.stallAt = now() + 5; }
        } else {
          j.text = kind === "ir_extras" ? IR_HEADER + "\n" + END_ROW + "\n" : smallCsv(kind, a, b);
          j.cap = 0;
        }
        jobs.set(sid, j);
        tick();
        if (f.get("__lost")) { res.writeHead(408); res.end("Request Timeout"); return; }
        return json(res, 201, { sid });
      }
      mm = /^search\/jobs\/([^/]+)\/control$/.exec(path);
      if (mm && req.method === "POST") {
        const j = jobs.get(decodeURIComponent(mm[1]));
        const f = await form(req);
        if (!j || j.deleted || j.expired) return refuse(res, 404, "Unknown sid.");
        const act = f.get("action");
        j.lastTouch = now();
        if (act === "touch") stats.touches++;
        else if (act === "cancel") { stats.cancels++; j.deleted = true; }
        else if (act === "finalize" && j.kind === "ir_web" && !isDone(j)) { j.finalRows = Math.floor(scanned(j) / week.k) * week.k; j.finalized = true; j.finalMsg = "Search finalized."; stats.finalized++; }
        return json(res, 200, { messages: [{ type: "INFO", text: "ok" }] });
      }
      mm = /^search\/(?:v2\/)?jobs\/([^/]+)$/.exec(path);
      if (mm) {
        const j = jobs.get(decodeURIComponent(mm[1]));
        if (!j || j.deleted || j.expired) return refuse(res, 404, "Unknown sid.");
        if (req.method === "DELETE") { j.deleted = true; stats.deletes++; return json(res, 200, {}); }
        j.lastTouch = now();
        return json(res, 200, { entry: [{ content: status(j) }] });
      }
      mm = /^search\/(?:v2\/)?jobs\/([^/]+)\/results$/.exec(path);
      if (mm && req.method === "GET") {
        const j = jobs.get(decodeURIComponent(mm[1]));
        if (!j || j.deleted || j.expired || !isDone(j)) return refuse(res, 404, "Unknown sid.");
        j.lastTouch = now();
        if (F.p408 && rand() < F.p408) { stats.page408++; res.writeHead(408); res.end("Request Timeout"); return; }
        const offset = Number(u.searchParams.get("offset") || 0), count = Math.min(Number(u.searchParams.get("count") || 0) || 50000, cfg.maxPage);
        stats.pages++;
        if (j.kind !== "ir_web") { res.writeHead(200, { "content-type": "text/csv" }); res.end(offset === 0 ? j.text : IR_HEADER + "\n"); return; }
        const rr = resultRows(j);
        const total = status(j).resultCount;
        if (F.kill > 0 && offset >= 0.6 * total && offset > 0) { F.kill--; j.expired = true; stats.killed = (stats.killed || 0) + 1; return refuse(res, 404, "Unknown sid."); }
        const endRow = total;                                  // the ~end row is the last result (not when finalized or truncated)
        const withEnd = !j.finalized && (j.maxCount === null || rr + 1 <= j.maxCount);
        const r1 = Math.min(endRow, offset + count);
        const dataEnd = Math.min(r1, rr);
        const n = Math.max(0, dataEnd - offset);
        res.writeHead(200, { "content-type": "text/csv" });
        const cut = F.reset && n > 0 && rand() < F.reset ? Math.floor(rand() * n) : -1;
        const stall = F.stall && n > 0 && cut < 0 && rand() < F.stall ? Math.floor(rand() * n) : -1;
        await writeRows(res, j.segs, Math.min(offset, rr), dataEnd, { withHeader: true, withEnd: withEnd && r1 > rr, cutAt: cut, stallAt: stall });
        return;
      }
      refuse(res, 404, "not found");
    } catch (e) {
      try { res.writeHead(500); res.end(String(e)); } catch { /* sent */ }
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => {
    const port = server.address().port;
    resolve({
      url: `http://127.0.0.1:${port}`, port, stats, week, cfg, server, jobs,
      fetchImpl: (u, x) => fetch(`http://127.0.0.1:${port}${u}`, x),
      /** jobs of the user that are still alive (not deleted, cancelled or expired) */
      leftJobs: () => live().map((j) => j.sid),
      /** requests in [from, to) ms */
      requestsIn: (from, to) => stats.reqLog.filter(([t]) => t >= from && t < to).length,
      close: () => new Promise((r) => { clearInterval(ticker); server.closeAllConnections?.(); server.close(() => r()); }),
    });
  }));
}
