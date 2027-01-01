// Role quotas and job sizing for the IR search jobs (0.1.8 design section 6.1-6.2, R16, R17).
//
// The quotas are read at run time from built-in splunkd endpoints only:
//   authentication/current-context      -> the user's name and roles
//   authorization/roles/<role>          -> srchDiskQuota, srchJobsQuota, cumulativeSrchJobsQuota,
//                                          srchMaxTime (and their imported_ values)
//   search/jobs (the user's own jobs)   -> searches running now and the disk they hold
// A user's quota is the largest over their roles (Splunk's rule). When a role cannot be read
// (403 is expected for non-admins) the defaults apply: the admin defaults (10000 MB, 50 searches)
// for the admin and sc_admin roles, else the "user" defaults (100 MB, 3 searches). Role names
// and the user name are used only inside request paths: they are never kept in the quota
// record, a plan, a progress event or an error.
import GEN_TABLES from "../engine/generated/tables.json" with { type: "json" };

// the constants of webprint/budget.py JOBS (generated/tables.json "baseline_budget", so Python
// and JS cannot drift; test_js_parity checks the generated file is current)
export const JOBS = Object.freeze({ ...GEN_TABLES.baseline_budget.jobs });

const ADMIN_ROLES = new Set(["admin", "sc_admin"]);
const MB = 2 ** 20;

const clamp = (x, lo, hi) => Math.min(hi, Math.max(lo, x));

/** A quota number of a role: 0 or negative means "unlimited" in Splunk (taken as the admin default). */
function quotaNum(v, unlimited, lo, hi) {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  if (!Number.isFinite(n)) return null;
  if (n <= 0) return unlimited;
  return clamp(Math.floor(n), lo, hi);
}

/** srchMaxTime as seconds: a number, or a number with a unit suffix ("8h", "100s", "10m", "1d");
 * an unknown suffix, 0 or a negative value is "absent" (null). */
export function parseMaxTime(v) {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v === "number") return v > 0 ? v : null;
  const m = /^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$/i.exec(String(v));
  if (!m) return null;
  const n = Number(m[1]) * ({ "": 1, s: 1, m: 60, h: 3600, d: 86400 })[m[2].toLowerCase()];
  return n > 0 ? n : null;
}

/** The quota fields of one role's content ({disk, jobs, cum, maxTime}; null where absent). */
export function roleQuota(c) {
  const A = JOBS.QUOTA_ADMIN;
  const best = (a, b) => (a === null ? b : b === null ? a : Math.max(a, b));
  // an imported_ value of 0 means "no imported role" (docker Splunk 10.6 reports 0 for a role
  // that imports none), never "unlimited": only a positive imported value counts
  const disk = best(quotaNum(c?.srchDiskQuota, A.disk_mb, 1, 1e7), quotaNum(c?.imported_srchDiskQuota, null, 1, 1e7));
  const jobs = best(quotaNum(c?.srchJobsQuota, A.jobs, 1, 1e4), quotaNum(c?.imported_srchJobsQuota, null, 1, 1e4));
  // cumulative quotas are shared by every user of the role: they only cap (never raise)
  const cum = quotaNum(c?.cumulativeSrchJobsQuota, null, 1, 1e4);
  const mt = parseMaxTime(c?.srchMaxTime);
  const imt = parseMaxTime(c?.imported_srchMaxTime);
  return { disk, jobs, cum, maxTime: mt === null ? imt : imt === null ? mt : Math.max(mt, imt),
    imported: Array.isArray(c?.imported_roles) ? c.imported_roles.map(String) : [] };
}

const content = (json) => json?.entry?.[0]?.content || null;

/**
 * Read the quota of the current user. client: a SplunkClient. → quota record
 *   {source: "roles" | "admin_default" | "user_default", diskMB, jobs, cumJobs, srchMaxTime,
 *    running, usedMB, readAt}
 * Never throws for a refused read (except an abort); every failure falls back to the defaults.
 */
export async function readQuota(client, { signal = null, now = () => Date.now() } = {}) {
  const U = JOBS.QUOTA_USER, A = JOBS.QUOTA_ADMIN;
  const base = (path) => client.ns(path);
  const get = (url) => client.request(url, { params: { output_mode: "json" }, signal });
  const rethrowAbort = (e) => { if (e?.name === "AbortError") throw e; };
  let user = null, roles = [];
  try {
    const c = content(await get(base("authentication/current-context")));
    user = typeof c?.username === "string" && c.username ? c.username : null;
    roles = Array.isArray(c?.roles) ? c.roles.map(String) : [];
  } catch (e) { rethrowAbort(e); }
  const out = { source: "user_default", diskMB: U.disk_mb, jobs: U.jobs, cumJobs: null, srchMaxTime: null, running: 0, usedMB: 0, readAt: now() };
  if (!user) return out;
  // each role once, imported roles too (depth <= 8)
  const seen = new Set();
  let level = roles.slice(), failed = false, disk = null, jobs = null, cum = null, maxTime = null;
  for (let depth = 0; depth <= 8 && level.length && !failed; depth++) {
    const next = [];
    for (const r of level) {
      if (seen.has(r)) continue;
      seen.add(r);
      let q;
      try {
        q = roleQuota(content(await get(base(`authorization/roles/${encodeURIComponent(r)}`))));
      } catch (e) { rethrowAbort(e); failed = true; break; }
      if (q.disk !== null) disk = disk === null ? q.disk : Math.max(disk, q.disk);
      if (q.jobs !== null) jobs = jobs === null ? q.jobs : Math.max(jobs, q.jobs);
      if (q.cum !== null) cum = cum === null ? q.cum : Math.max(cum, q.cum);
      if (q.maxTime !== null) maxTime = maxTime === null ? q.maxTime : Math.max(maxTime, q.maxTime);
      next.push(...q.imported);
    }
    level = next;
  }
  if (failed || disk === null || jobs === null) {
    const admin = roles.some((r) => ADMIN_ROLES.has(r));
    Object.assign(out, admin ? { source: "admin_default", diskMB: A.disk_mb, jobs: A.jobs } : { source: "user_default", diskMB: U.disk_mb, jobs: U.jobs });
  } else {
    Object.assign(out, { source: "roles", diskMB: disk, jobs, cumJobs: cum, srchMaxTime: maxTime });
  }
  // the user's own jobs: running searches and the disk they hold (other owners are ignored, R16)
  try {
    const json = await client.request(`${client.base}/servicesNS/${encodeURIComponent(user)}/-/search/jobs`, { signal,
      params: [["output_mode", "json"], ["count", "200"], ["f", "isDone"], ["f", "dispatchState"], ["f", "diskUsage"], ["f", "sid"]] });
    let running = 0, used = 0;
    for (const e of json?.entry || []) {
      const owner = e?.acl?.owner ?? e?.author ?? null;
      if (owner !== user) continue;
      const c = e.content || {};
      const done = c.isDone === true || c.isDone === "1" || c.dispatchState === "DONE" || c.dispatchState === "FAILED";
      if (!done) running++;
      const d = Number(c.diskUsage);
      if (Number.isFinite(d) && d > 0) used += d;
    }
    out.running = running;
    out.usedMB = Math.round((used / MB) * 10) / 10;
  } catch (e) { rethrowAbort(e); }
  user = null; roles = null;     // nothing of them is kept
  return out;
}

/**
 * Review F3: whether the user's free search disk (QUOTA_FILL of it) holds one slice of the
 * smallest size. The plan and the disk-quota recovery (splunk.js _diskWait) apply the same test,
 * so a quota too full for the smallest slice is refused before any fetch, not near the end.
 */
export function diskFitsMinSlice(q, diskBytesPerRow = null) {
  if (!q) return true;
  const free = Math.max(0, Number(q.diskMB) - (Number(q.usedMB) || 0)) * MB * JOBS.QUOTA_FILL;
  return free >= JOBS.MIN_SLICE_ROWS * (diskBytesPerRow > 0 ? diskBytesPerRow : JOBS.DISK_BYTES_PER_ROW_DEFAULT);
}

/** The text of a disk-quota refusal (numbers and fixed words only) */
export const diskFullText = (q) => `Your Splunk search disk quota (${Math.round(Number(q?.diskMB) || 0)} MB) is used by other searches; free it or ask an admin`;

/**
 * Concurrency and slice size from a quota record (section 6.2).
 *   purpose: "baseline" | "live"; bytesPerRow: bytes of a row as sent (the hold cap);
 *   diskBytesPerRow: bytes of a row in the job's result (the disk cap); rowsPerSec: measured
 *   rows per second of a job (the srchMaxTime cap); ownHeldMB: our own done-not-deleted jobs
 *   → {concurrency, sliceRows, maxCount, diskShareBytes}
 */
export function jobSizing(quota, { purpose = "baseline", baseRows = null, bytesPerRow = null, diskBytesPerRow = null,
  rowsPerSec = null, ownHeldMB = 0 } = {}) {
  const q = quota || { diskMB: JOBS.QUOTA_USER.disk_mb, jobs: JOBS.QUOTA_USER.jobs, running: 0, usedMB: 0, cumJobs: null };
  let C = Math.min(q.jobs - (q.running || 0) - JOBS.JOBS_RESERVED, JOBS.CONCURRENCY_MAX);
  if (q.cumJobs) C = Math.min(C, q.cumJobs);
  C = clamp(C, 1, JOBS.CONCURRENCY_MAX);
  const freeBytes = Math.max(0, q.diskMB * MB - ((q.usedMB || 0) + (ownHeldMB || 0)) * MB);
  const diskShareBytes = (JOBS.QUOTA_FILL * freeBytes) / C;
  const dbr = diskBytesPerRow > 0 ? diskBytesPerRow : JOBS.DISK_BYTES_PER_ROW_DEFAULT;
  const bpr = bytesPerRow > 0 ? bytesPerRow : JOBS.DISK_BYTES_PER_ROW_DEFAULT;
  const rowsByDisk = Math.floor(diskShareBytes / dbr);
  const rowsByHold = Math.floor(JOBS.SLICE_HOLD_BYTES / bpr);
  const rowsByTime = q.srchMaxTime > 0 && rowsPerSec > 0 ? Math.floor(0.5 * q.srchMaxTime * rowsPerSec) : Infinity;
  const base = baseRows ?? (purpose === "live" ? 100_000 : 1_000_000);
  const sliceRows = Math.max(JOBS.MIN_SLICE_ROWS, Math.min(base, rowsByDisk, rowsByHold, rowsByTime));
  // R13: never truncate silently; the cap is far above a slice and at most what the disk share allows
  const byDiskMax = Math.floor(diskShareBytes / dbr);
  const maxCount = Math.max(Math.ceil(1.5 * sliceRows) + 10, Math.min(Math.max(JOBS.MAX_COUNT_FACTOR * sliceRows, JOBS.MAX_COUNT_MIN), byDiskMax));
  return { concurrency: C, sliceRows, maxCount, diskShareBytes: Math.floor(diskShareBytes) };
}

/** The quota facts a plan and a progress event may carry (numbers and fixed words only). */
export function quotaFacts(q, sizing = null) {
  if (!q) return null;
  return { source: q.source, diskMB: q.diskMB, jobs: q.jobs, running: q.running || 0, usedMB: q.usedMB || 0,
    ...(sizing ? { concurrency: sizing.concurrency, sliceRows: sizing.sliceRows } : {}) };
}
