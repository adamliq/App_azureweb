// Splunk REST client for the engine worker (splunk/DESIGN.md section 6.5). fortiprint's
// SplunkClient (requests through Splunk Web's splunkd proxy, `/<locale>/splunkd/__raw/...`, the
// session cookie and the X-Splunk-Form-Key header from the splunkweb_csrf_token_<port> cookie),
// extended with:
//
//   * exportCsv: POST search/v2/jobs/export (output_mode=csv), the response body streamed;
//   * jobCsv: the fallback when export is blocked: a job, polled until done (failed and
//     finalized jobs reported), its results paged as CSV with up to two requests in flight
//     and stitched into one CSV stream (one header), the job deleted at the end;
//   * retries with back-off for transient failures (network errors, 5xx) on every request
//     that has not started to deliver a body.
//   * 0.1.8 (design section 6): jobStream, the IR slices' search job paged as raw bytes with an
//     idle guard and page resume; dispatch with our own sid (idempotent retry), back-off on
//     408/429/503 honouring Retry-After, one shared cool-down, a retry budget per build; the
//     queued, stalled, truncated and expired states; a registry of the jobs we created, so a
//     cancel or a failure deletes every one of them.
//
// No server-side component; no other origin is ever contacted (the base path is relative).

export function csrfFromCookie(cookie, port) {
  const re = port ? new RegExp(`(?:^|; )splunkweb_csrf_token_${port}=([^;]*)`) : /(?:^|; )splunkweb_csrf_token_\d+=([^;]*)/;
  const m = String(cookie || "").match(re);
  return m ? decodeURIComponent(m[1]) : null;
}

import { JOBS } from "./quota.js";
import { scrubText } from "./scrub.js";

export class SplunkError extends Error {
  constructor(message, { status, messages, finalized = false, job = null, transient = false, code = null, retryAfter = null } = {}) {
    super(message);
    this.name = "SplunkError";
    this.status = status;
    this.messages = messages || [];
    this.finalized = finalized;   // the job was stopped early (disk quota, time limit, a user)
    this.job = job;
    this.transient = transient;
    // 0.1.8: "queued" (no search slot for too long), "stalled", "truncated" (max_count reached),
    // "job_expired" (404: ttl or auto_cancel reaped it), "disk_quota", "retry_budget", "idle"
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

/** the sid charset we create and accept (design invariant 4) */
export const SID_RE = /^[A-Za-z0-9_.-]{1,128}$/;

/** a dispatch refused for a quota or a busy search head: no job was created */
export const QUOTA_RE = /quota|concurrent|maximum number of/i;
const DISK_RE = /disk (?:usage )?quota|disk usage|diskquota|srchDiskQuota/i;
const EXISTS_RE = /already exists|duplicate (?:sid|search id)/i;

/**
 * The wait before retry `attempt` of a refused or lost request (ms): Retry-After (seconds or an
 * HTTP date, capped at RETRY_AFTER_CAP_S) or back-off 2^attempt, at most BACKOFF_CAP_MS, with
 * jitter. `rand` is injectable for tests.
 */
export function retryWait(e, attempt, { backoffMs = JOBS.BACKOFF_MS, capMs = JOBS.BACKOFF_CAP_MS, rand = Math.random, now = Date.now } = {}) {
  let ms = null;
  const ra = e?.retryAfter;
  if (ra !== null && ra !== undefined && ra !== "") {
    const n = Number(ra);
    if (Number.isFinite(n) && n >= 0) ms = n * 1000;
    else {
      const t = Date.parse(String(ra));
      if (Number.isFinite(t)) ms = Math.max(0, t - now());
    }
    if (ms !== null) ms = Math.min(ms, JOBS.RETRY_AFTER_CAP_S * 1000);
  }
  // Retry-After is a floor, never a fixed rate: a proxy that answers "Retry-After: 2" to every
  // request would otherwise be asked again every 2 s for as long as it refuses
  const back = Math.min(capMs, backoffMs * 2 ** Math.min(attempt, 5));
  ms = Math.max(ms ?? 0, back);
  const [j0, j1] = JOBS.JITTER;
  return Math.round(ms * (j0 + (j1 - j0) * rand()));
}

export const sleep = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) { reject(signal.reason ?? new DOMException("aborted", "AbortError")); return; }
  // the listener goes when the timer fires: a build's signal sees thousands of sleeps (polls,
  // cool-downs), and a listener left on it per sleep is a leak
  const onAbort = () => { clearTimeout(t); reject(signal.reason ?? new DOMException("aborted", "AbortError")); };
  const t = setTimeout(() => { signal?.removeEventListener?.("abort", onAbort); resolve(); }, ms);
  signal?.addEventListener("abort", onAbort, { once: true });
});

function messagesOf(json) {
  const m = json?.messages || json?.entry?.[0]?.content?.messages || [];
  return m.map((x) => `${x.type}: ${x.text}`);
}

export function isTransient(e) {
  if (!e || e.name === "AbortError") return false;
  // the build's retry budget is spent, or the disk quota is used by other searches: final
  if (e.code === "retry_budget" || e.code === "disk_quota_full") return false;
  if (e instanceof TypeError) return true;                 // fetch: network failure
  if (e.transient) return true;
  if (e.status === 408 || e.status === 429) return true;     // a proxy timeout, a busy search head
  return e.status >= 500 && e.status < 600 && e.status !== 501;
}

/** The search string as splunkd wants it: generating searches start with "|". */
export function searchText(s) {
  const t = String(s).trim();
  return t.startsWith("|") || /^search\s/i.test(t) ? t : "search " + t;
}

export class SplunkClient {
  constructor({ splunkdPath = "/en-US/splunkd/__raw", csrf = null, app = "webprint", user = "-",
                fetchImpl = (...a) => fetch(...a), pageSize = 50000, retries = 3, backoffMs = 1000,
                pollMs = JOBS.POLL_MS, pagesInFlight = 2, irPageSize = null, dispatchRetries = JOBS.DISPATCH_RETRIES,
                pageRetries = JOBS.PAGE_RETRIES, idleMs = JOBS.IDLE_MS, pollMaxMs = JOBS.POLL_MAX_MS, queueMaxS = JOBS.QUEUE_WAIT_MAX_S,
                stallS = JOBS.JOB_STALL_S, touchS = JOBS.TOUCH_S, retryBudget = JOBS.RETRY_BUDGET, backoffCapMs = JOBS.BACKOFF_CAP_MS,
                rand = Math.random } = {}) {
    this.base = splunkdPath.replace(/\/$/, "");
    if (/^[a-z][a-z0-9+.-]*:/i.test(this.base) || this.base.startsWith("//")) {
      throw new Error("splunkdPath must be a same-origin path");
    }
    this.csrf = csrf;
    this.app = app;
    this.user = user;
    this.fetch = fetchImpl;
    this.pageSize = pageSize;
    this.retries = retries;
    this.backoffMs = backoffMs;
    this.pollMs = pollMs;
    this.pagesInFlight = pagesInFlight;
    // O10 (splunk/PERFORMANCE.md "Memory guard"): the IR job fallback holds pagesInFlight pages of
    // text at once; 2 x 20 000 rows (about 20 MB) instead of 3 x 50 000 (about 80 MB)
    this.irPageSize = irPageSize ?? Math.min(pageSize, 20000);
    this.dispatchRetries = dispatchRetries;
    this.pageRetries = pageRetries;
    // a response that delivers no byte for idleMs is aborted by us (and resumed): below the 30 s
    // idle cut of common proxies and load balancers, so the abort is ours and is retried
    this.idleMs = idleMs;
    this.pollMaxMs = pollMaxMs;
    this.queueMaxS = queueMaxS;
    this.stallS = stallS;
    this.touchS = touchS;
    this.backoffCapMs = backoffCapMs;
    this.rand = rand;
    // R18: one cool-down for every worker (a 429, 503 or quota refusal sets it) and a retry
    // budget per build (resetBudget); R19/6.6: every sid we created until it is deleted
    this.coolUntil = 0;
    this.coolStreak = 0;          // refusals since the last success, over every worker
    this.probeAt = 0;             // after a cool-down one request goes first (the probe)
    this.retryBudget = retryBudget;
    this.retriesLeft = retryBudget;
    this.retryCount = 0;
    this.jobs = new Set();
    this.lastWait = null;         // {code, s}: the latest wait (progress; no text from Splunk)
    this.onWait = null;           // (wait) => void
  }

  /** a new build: the retry budget and the counters start again */
  resetBudget(n = this.retryBudget) { this.retriesLeft = n; this.retryCount = 0; this.lastWait = null; this.coolStreak = 0; this.probeAt = 0; }

  /** a unit of work completed (one slice): one retry comes back to the budget, up to its size.
   * The budget bounds retries without progress (a storm, a Splunk that keeps dropping us), not
   * the sporadic faults of a long build: 0.5 % of requests failing over 500 slices is no storm */
  refund(n = 1) { this.retriesLeft = Math.min(this.retryBudget, this.retriesLeft + n); }

  /** count one retry against the build's budget; throws when it is spent (R18) */
  spend(e) {
    this.retryCount++;
    if (--this.retriesLeft < 0) {
      const st = e?.status ? `HTTP ${e.status}` : (e?.code || "network error");
      throw new SplunkError(`Splunk kept refusing or dropping the searches (last: ${st}); try again later`, { code: "retry_budget" });
    }
  }

  /** wait out the shared cool-down (every dispatch and page request does). After a refusal
   * the first request past the cool-down is a probe; the others wait for its answer (a success
   * clears the streak, a refusal cools again), or go when the probe has been out for probeMs. */
  async coolWait(signal, probeMs = 5000) {
    for (;;) {
      const ms = this.coolUntil - Date.now();
      if (ms > 0) { await sleep(ms, signal); continue; }
      if (this.coolStreak === 0) return;
      const t = Date.now();
      if (t - this.probeAt >= probeMs) { this.probeAt = t; return; }
      await sleep(Math.min(250, probeMs), signal);
    }
  }

  /** a request Splunk accepted: the refusal streak ends */
  coolOk() { if (this.coolStreak) { this.coolStreak = 0; this.probeAt = 0; } }

  /** set the shared cool-down after a refusal: at least `ms` from now, growing with the refusals
   * since the last success over every worker (never shortens it) */
  cool(ms, code) {
    const streak = this.coolStreak++;
    const back = Math.min(this.backoffCapMs, this.backoffMs * 2 ** Math.min(streak, 5));
    const wait = Math.max(ms, Math.round(back * (JOBS.JITTER[0] + (JOBS.JITTER[1] - JOBS.JITTER[0]) * this.rand())));
    this.coolUntil = Math.max(this.coolUntil, Date.now() + wait);
    this.probeAt = 0;
    this._wait(code, wait);
    return wait;
  }

  _wait(code, ms) {
    this.lastWait = { code, s: Math.max(0, Math.round(ms / 1000)) };
    this.onWait?.(this.lastWait);
  }

  /** the wait code of an error (progress: fixed words only) */
  static waitCode(e) {
    if (e?.code === "idle") return "idle";
    if (e?.status === 429 || e?.status === 503 || e?.status === 408) return `http_${e.status}`;
    if (e?.status >= 500) return "http_5xx";
    return "network";
  }

  ns(path) {
    return `${this.base}/servicesNS/${encodeURIComponent(this.user)}/${encodeURIComponent(this.app)}/${path}`;
  }

  _headers(accept = "application/json", form = false) {
    const h = { "X-Requested-With": "XMLHttpRequest", Accept: accept };
    if (this.csrf) h["X-Splunk-Form-Key"] = this.csrf;
    if (form) h["Content-Type"] = "application/x-www-form-urlencoded";
    return h;
  }

  async _withRetry(fn, signal) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await fn();
      } catch (e) {
        if (!isTransient(e) || attempt >= this.retries) throw e;
        let ms = retryWait(e, attempt, { backoffMs: this.backoffMs, capMs: this.backoffCapMs, rand: this.rand });
        if (e?.status === 429 || e?.status === 503) ms = this.cool(ms, SplunkClient.waitCode(e));
        else this._wait(SplunkClient.waitCode(e), ms);
        await sleep(ms, signal);
      }
    }
  }

  async _fail(res, method, url) {
    const text = await res.text().catch(() => "");
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON error page */ }
    const msgs = messagesOf(json).map((m) => scrubText(m));
    const hint = res.status === 401 || res.status === 403 ? " (your Splunk session may have expired - log in again and reload this page)" : "";
    // the path without the query (never the user name of a listing: R16) and Splunk's messages scrubbed
    const shown = String(url).replace(/\/servicesNS\/[^/]+\//, "/servicesNS/-/");
    return new SplunkError(`Splunk REST ${method} ${shown} failed: HTTP ${res.status}${msgs.length ? ` - ${msgs.join("; ")}` : ""}${hint}`,
      { status: res.status, messages: msgs, retryAfter: res.headers?.get?.("retry-after") ?? null });
  }

  /** JSON request with retries. */
  async request(url, { method = "GET", params = null, form = null, signal, retry = true } = {}) {
    const qs = params ? `?${new URLSearchParams(params)}` : "";
    const once = async () => {
      const res = await this.fetch(url + qs, { method, headers: this._headers("application/json", !!form),
        body: form ? new URLSearchParams(form).toString() : undefined, credentials: "same-origin", signal });
      if (!res.ok) throw await this._fail(res, method, url);
      const text = await res.text();
      try { return text ? JSON.parse(text) : null; } catch { return null; }
    };
    return retry ? this._withRetry(once, signal) : once();
  }

  /** Raw response (body not read) with retries until the headers arrive. */
  async raw(url, { method = "GET", params = null, form = null, signal, accept = "text/csv" } = {}) {
    const qs = params ? `?${new URLSearchParams(params)}` : "";
    return this._withRetry(async () => {
      const res = await this.fetch(url + qs, { method, headers: this._headers(accept, !!form),
        body: form ? new URLSearchParams(form).toString() : undefined, credentials: "same-origin", signal });
      if (!res.ok) throw await this._fail(res, method, url);
      return res;
    }, signal);
  }

  // ----------------------------------------------------------------------------- export

  /**
   * Stream a search's results as CSV (search/v2/jobs/export). Returns the response body. The
   * caller checks the IR sentinel: export reports a failure after the headers only in-band.
   */
  async exportCsv(search, { earliest, latest, signal } = {}) {
    const form = { search: searchText(search), output_mode: "csv", count: "0", auto_cancel: "60" };
    if (earliest !== undefined && earliest !== null) form.earliest_time = String(earliest);
    if (latest !== undefined && latest !== null) form.latest_time = String(latest);
    const idle = idleGuard(signal, this.idleMs);
    try {
      const res = await this.raw(this.ns("search/v2/jobs/export"), { method: "POST", form, signal: idle.signal });
      if (!res.body) throw new SplunkError("Splunk export returned no body", { transient: true });
      return idle.wrap(res.body);
    } catch (e) { idle.done(); throw idle.why(e); }
  }

  // -------------------------------------------------------------------------------- jobs

  /**
   * Dispatch a search job. → sid.
   *   sid: our own id (`id`, checked against SID_RE); with it a lost reply (408, 502, 504, a
   *     network error) or an "already exists" answer is settled by a GET of the job, so a retry
   *     never makes a second job (R19). The sid enters the registry before the first await.
   *   maxCount: max_count (results kept); ttl / autoCancel: seconds
   * Refusals that created no job (429, 503, a quota or "maximum number of" message) are retried
   * up to dispatchRetries times with back-off (Retry-After honoured; the shared cool-down set);
   * 401 / 403 and other 4xx fail at once. A disk-quota refusal throws code "disk_quota" (the
   * source decides, R17).
   */
  async createJob(search, { earliest, latest, ttl = 900, autoCancel = 120, maxCount = null, sid = null, signal, retries = null } = {}) {
    const form = { search: searchText(search), output_mode: "json", ttl: String(ttl), exec_mode: "normal",
                   auto_cancel: String(autoCancel) };
    if (maxCount !== null && maxCount !== undefined) form.max_count = String(Math.floor(maxCount));
    if (earliest !== null && earliest !== undefined && earliest !== "") form.earliest_time = String(earliest);
    if (latest !== null && latest !== undefined && latest !== "") form.latest_time = String(latest);
    if (sid !== null) {
      if (!SID_RE.test(String(sid))) throw new Error("createJob: invalid sid");
      form.id = String(sid);
      this.jobs.add(String(sid));
    }
    const max = retries ?? this.dispatchRetries;
    for (let attempt = 0; ; attempt++) {
      await this.coolWait(signal);
      let e;
      try {
        const json = await this.request(this.ns("search/jobs"), { method: "POST", form, signal, retry: false });
        const got = json?.sid ? String(json.sid) : null;
        if (!got) throw new SplunkError("Splunk did not return a search id", { messages: messagesOf(json) });
        this.coolOk();
        if (sid !== null && got !== String(sid)) {
          // Splunk ignored `id`: track its sid instead (a lost reply can then leave a job that
          // nobody polls; auto_cancel reaps it)
          this.jobs.delete(String(sid));
          if (!SID_RE.test(got)) throw new SplunkError("Splunk returned an unexpected search id");
        }
        // the registry holds the jobs dispatched with our own sid (the IR slices); other callers
        // (context jobs, small searches) delete their own
        if (sid !== null) this.jobs.add(got);
        return got;
      } catch (err) { e = err; }
      // review F4: a POST cancelled in flight may have made the job on the search head: the sid
      // (our own) stays in the registry, so the build's cleanup DELETEs it (a 404 is harmless)
      if (e?.name === "AbortError") throw e;
      const st = e instanceof SplunkError ? e.status : (e instanceof TypeError ? 0 : -1);
      const text = (e?.messages || []).join(" ") + " " + String(e?.message || "");
      // the reply was lost, or the job is there already: does it exist?
      if (sid !== null && ([408, 502, 504, 0].includes(st) || (st >= 400 && st < 500 && EXISTS_RE.test(text)))) {
        const found = await this._exists(sid, signal);
        if (found) { this.jobs.add(String(sid)); return String(sid); }
      }
      if (st === 401 || st === 403) { if (sid !== null) this._forget(sid); throw e; }
      if ((st === 400 || st === 503 || st === 429) && DISK_RE.test(text)) {
        if (sid !== null) this._forget(sid);
        throw Object.assign(e, { code: "disk_quota" });
      }
      const retriable = [429, 503, 408, 502, 504, 0].includes(st) || ((st === 400 || st === 503) && QUOTA_RE.test(text));
      if (!retriable || attempt >= max) { if (sid !== null) this._forget(sid); throw e; }
      this.spend(e);
      let ms = retryWait(e, attempt, { backoffMs: this.backoffMs, capMs: this.backoffCapMs, rand: this.rand });
      if (st === 429 || st === 503 || QUOTA_RE.test(text)) ms = this.cool(ms, st > 0 ? `http_${st}` : "network");
      else this._wait(SplunkClient.waitCode(e), ms);
      this.onDispatchWait?.(st, ms, attempt);
      await sleep(ms, signal);
    }
  }

  _forget(sid) { this.jobs.delete(String(sid)); }

  /** does job `sid` exist? (the idempotent dispatch check; any failure answers no) */
  async _exists(sid, signal) {
    try {
      await this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}`), { params: { output_mode: "json" }, signal });
      return true;
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      return false;
    }
  }

  async jobStatus(sid, { signal } = {}) {
    let json;
    try {
      json = await this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}`), { params: { output_mode: "json" }, signal });
    } catch (e) {
      // R20: the job is gone (ttl or auto_cancel reaped it, or someone deleted it)
      if (e instanceof SplunkError && e.status === 404) throw Object.assign(e, { code: "job_expired" });
      throw e;
    }
    return json?.entry?.[0]?.content || {};
  }

  static jobWarnings(c) {
    const out = [];
    if (c.isFinalized === true || c.isFinalized === "1") out.push("The search was finalized (stopped early) - results cover only part of the time range.");
    for (const m of c.messages || []) {
      const type = String(m.type || "").toUpperCase();
      if (type === "ERROR" || type === "FATAL" || type === "WARN") out.push(`${type}: ${scrubText(m.text)}`);
    }
    return out;
  }

  /**
   * Poll until done; failed jobs throw; finalized jobs throw with finalized=true. The interval
   * grows from pollMs to pollMaxMs while the job's progress does not change (R18). A job QUEUED
   * (no search slot) for longer than queueMaxS throws code "queued"; a RUNNING job whose
   * progress and counts do not move for stallS throws code "stalled" (R21); both are cancelled
   * first. A 404 throws code "job_expired".
   */
  async waitForJob(sid, { onProgress, signal, stopIfFinalized = true } = {}) {
    let interval = this.pollMs, lastKey = null, lastMove = Date.now(), queuedSince = null;
    for (;;) {
      const c = await this.jobStatus(sid, { signal });
      onProgress?.({ sid, state: c.dispatchState, progress: Number(c.doneProgress || 0),
                     events: Number(c.eventCount || 0), results: Number(c.resultCount || 0) });
      const msgs = (c.messages || []).map((m) => `${m.type}: ${scrubText(m.text)}`);
      if (c.isFailed === true || c.isFailed === "1" || c.dispatchState === "FAILED") {
        throw new SplunkError(`search failed${msgs.length ? `: ${msgs.join("; ")}` : ""}`, { messages: msgs, job: c });
      }
      if (stopIfFinalized && (c.isFinalized === true || c.isFinalized === "1" || c.dispatchState === "FINALIZING")) {
        throw new SplunkError(`search was finalized before it finished${msgs.length ? `: ${msgs.join("; ")}` : ""}`,
          { messages: msgs, finalized: true, job: c });
      }
      if (c.isDone === true || c.isDone === "1" || c.dispatchState === "DONE") return c;
      const now = Date.now();
      if (c.dispatchState === "QUEUED") {
        queuedSince ??= now;
        this._wait("queued", now - queuedSince);
        if (now - queuedSince > this.queueMaxS * 1000) {
          await this.control(sid, "cancel").catch(() => {});
          throw new SplunkError(`the search waited ${Math.round((now - queuedSince) / 1000)} s for a search slot`, { code: "queued", transient: true });
        }
      } else queuedSince = null;
      const key = `${c.dispatchState}|${c.doneProgress}|${c.scanCount}|${c.eventCount}|${c.resultCount}`;
      if (key !== lastKey) { lastKey = key; lastMove = now; interval = this.pollMs; }
      else {
        interval = Math.min(this.pollMaxMs, Math.round(interval * 1.25));
        if (c.dispatchState === "RUNNING" && now - lastMove > this.stallS * 1000) {
          await this.control(sid, "cancel").catch(() => {});
          throw new SplunkError(`the search made no progress for ${Math.round((now - lastMove) / 1000)} s`, { code: "stalled", transient: true });
        }
      }
      await sleep(interval, signal);
    }
  }

  /** POST search/jobs/<sid>/control (touch, finalize, cancel): built in */
  async control(sid, action, { signal } = {}) {
    return this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}/control`), { method: "POST", form: { action }, signal, retry: false });
  }

  /** DELETE a job (best effort, `tries` times; ttl and auto_cancel reap what is left) */
  async deleteJob(sid, { tries = 2 } = {}) {
    for (let i = 0; i < tries; i++) {
      try {
        await this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}`), { method: "DELETE", retry: false });
        this.jobs.delete(String(sid));
        return true;
      } catch (e) {
        if (e instanceof SplunkError && e.status === 404) { this.jobs.delete(String(sid)); return true; }
      }
    }
    this.jobs.delete(String(sid));
    return false;
  }

  /** delete every job still in the registry (those whose sid starts with `prefix`: one build's),
   * 4 at a time (cancel, failure, watchdog stop) */
  async cleanupJobs({ capMs = 10000, prefix = "" } = {}) {
    const sids = [...this.jobs].filter((s) => s.startsWith(prefix));
    if (!sids.length) return 0;
    let i = 0;
    const one = async () => { while (i < sids.length) { const s = sids[i++]; await this.deleteJob(s); } };
    const all = Promise.all(Array.from({ length: Math.min(4, sids.length) }, one));
    let tmo;
    await Promise.race([all, new Promise((r) => { tmo = setTimeout(r, capMs); })]);
    clearTimeout(tmo);
    return sids.length;
  }

  /** One CSV page of a finished job's results (text). */
  async resultPage(sid, offset, count, { signal } = {}) {
    const res = await this.raw(this.ns(`search/v2/jobs/${encodeURIComponent(sid)}/results`), {
      params: { output_mode: "csv", offset: String(offset), count: String(count) }, signal });
    return res.text();
  }

  /**
   * A search run as a job, its results streamed as one CSV text (header once). Pages are
   * requested `pagesInFlight` at a time and delivered in order; `onPage({offset, rows})` marks
   * checkpoints. The job is deleted at the end, on success or failure.
   */
  jobCsv(search, { earliest, latest, signal, onProgress, onPage, startOffset = 0 } = {}) {
    const self = this;
    const enc = new TextEncoder();
    let sid = null, total = 0, offset = startOffset, header = null, done = false;
    const inflight = [];

    function next() {
      if (offset >= total) return;
      const o = offset;
      offset += self.irPageSize;
      inflight.push(self.resultPage(sid, o, self.irPageSize, { signal }).then((t) => ({ o, t })));
    }

    return new ReadableStream({
      async start() {
        sid = await self.createJob(search, { earliest, latest, signal });
        try {
          const st = await self.waitForJob(sid, { signal, onProgress });
          total = Number(st.resultCount || 0);
        } catch (e) { await self.deleteJob(sid); throw e; }
        for (let k = 0; k < self.pagesInFlight; k++) next();
      },
      async pull(ctl) {
        try {
          if (!inflight.length) {
            done = true;
            await self.deleteJob(sid);
            ctl.close();
            return;
          }
          const { o, t } = await inflight.shift();
          next();
          // every page repeats the header line: keep the first, drop the rest
          const nl = t.indexOf("\n");
          const head = nl < 0 ? t : t.slice(0, nl + 1);
          let body = t;
          if (header === null) header = head;
          else if (head === header || head.replace(/\r?\n$/, "") === header.replace(/\r?\n$/, "")) body = t.slice(head.length);
          const rows = countRows(body) - (o === startOffset ? 1 : 0);
          onPage?.({ sid, offset: o, rows, total });
          if (body) ctl.enqueue(enc.encode(body));
        } catch (e) {
          await self.deleteJob(sid);
          throw e;
        }
      },
      async cancel() { if (!done && sid) await self.deleteJob(sid); },
    });
  }

  /**
   * 0.1.8 (P4): a search run as a normal job, its results streamed page by page as raw bytes
   * (no res.text(), no re-encode), one CSV stream with one header. A page cut off mid-body
   * (network reset, idle abort, 5xx, 408, 429) is asked again from the first row it had not
   * delivered whole, so a reset costs at most the partial row and the search is never re-run for
   * a cut page. The job is deleted after its last page, on failure and on cancel.
   *   opts: sid (ours, SID_RE), ttl / autoCancel (s), maxCount (results kept: a done job with
   *   resultCount >= maxCount throws code "truncated", R13), pageRows (<= 50 000)
   * While the consumer does not read (back-pressure), the job is touched every touchS (R20).
   */
  jobStream(search, { earliest, latest, signal, onProgress, onPage, sid: want = null, ttl = JOBS.JOB_TTL_S, autoCancel = JOBS.JOB_AUTO_CANCEL_S,
                      maxCount = null, pageRows = null } = {}) {
    const self = this;
    const count = Math.max(1, Math.min(50000, pageRows ?? this.pageSize));
    const info = { sid: null, total: 0, pages: 0, pageRetries: 0, bytes: 0 };
    let sid = null, total = 0, offset = 0, done = false, page = null, toucher = null;
    const stopTouch = () => { if (toucher) { clearInterval(toucher); toucher = null; } };
    const finish = async () => { stopTouch(); if (sid) await self.deleteJob(sid); };
    const stream = new ReadableStream({
      async start() {
        // auto_cancel: far above the poll interval, so never while this page polls or touches it,
        // but a job whose page died (tab closed, crash) is cancelled instead of holding disk
        // quota; ttl (reset by every results request and touch) covers the paging; DELETE ends it
        sid = await self.createJob(search, { earliest, latest, signal, ttl, autoCancel, maxCount, sid: want });
        info.sid = sid;
        try {
          const st = await self.waitForJob(sid, { signal, onProgress });
          total = Number(st.resultCount || 0);
          info.total = total;
          const msgs = (st.messages || []).map((m) => String(m.text || ""));
          if ((maxCount > 0 && total >= maxCount) || msgs.some((m) => /truncat|max_count|maxresultrows/i.test(m))) {
            throw new SplunkError(`the search returned ${total} results, its max_count (${maxCount}): the slice is cut smaller`, { code: "truncated" });
          }
        } catch (e) { await finish(); throw e; }
        if (self.touchS > 0) {
          toucher = setInterval(() => { if (!done && sid) self.control(sid, "touch").catch(() => {}); }, self.touchS * 1000);
          toucher.unref?.();
        }
      },
      async pull(ctl) {
        try {
          for (;;) {
            if (!page) {
              if (offset >= total) { done = true; await finish(); ctl.close(); return; }
              page = { o: offset, want: Math.min(count, total - offset), got: 0, tries: 0, res: null, idle: null, cut: null, resumed: false };
            }
            const chunk = await self._pageRead(sid, page, signal, info);
            if (chunk === null) {                    // the page is complete
              onPage?.({ sid, offset: page.o, rows: page.got, total });
              info.pages++;
              offset = page.o + page.got;
              page = null;
              continue;
            }
            if (chunk.length) { info.bytes += chunk.length; ctl.enqueue(chunk); return; }
          }
        } catch (e) { done = true; await finish(); throw e; }
      },
      async cancel() {
        done = true;
        try { await page?.res?.cancel(); } catch { /* gone */ }
        await finish();
      },
    });
    stream.info = info;
    return stream;
  }

  /** The next complete rows of a page (bytes), an empty array when none yet, null when the page is done. */
  async _pageRead(sid, page, signal, info = null) {
    for (;;) {
      try {
        if (!page.res) {
          const off = page.o + page.got, n = page.want - page.got;
          if (n <= 0) return null;
          await this.coolWait(signal);
          page.idle = idleGuard(signal, this.idleMs);
          let res;
          try {
            res = await this.fetch(this.ns(`search/v2/jobs/${encodeURIComponent(sid)}/results`) + "?" + new URLSearchParams({ output_mode: "csv", offset: String(off), count: String(n) }),
              { method: "GET", headers: this._headers("text/csv"), credentials: "same-origin", signal: page.idle.signal });
          } catch (e) { throw page.idle.why(e); }
          if (!res.ok) {
            const err = await this._fail(res, "GET", `search/v2/jobs/${sid}/results`);
            if (err.status === 404) err.code = "job_expired";
            throw err;
          }
          if (!res.body) throw new SplunkError("results page without a body", { transient: true });
          this.coolOk();
          page.res = page.idle.wrap(res.body).getReader();
          // the first page's header is kept; every later page (and every retry) drops its own
          // (the header once sent: a page cut before its header re-reads it)
          page.cut = new RowCut({ skipHeader: page.o !== 0 || page.got > 0 || !!page.hdr });
        }
        const { value, done } = await page.res.read();
        if (done) {
          page.idle.done();
          // review F2: Splunk ends every CSV row with a newline, so an unterminated carry at a
          // clean end is a row cut by the network (a close-delimited response closed early by a
          // proxy): it is dropped and re-read with the rest of the page. Only the page's last
          // row, read the same way twice, is taken as a row without its newline.
          page.got += page.cut.takeRows();
          const c = page.cut.carry, last = page.got + 1 >= page.want;
          const whole = !!c && last && !!page.prev && sameBytes(page.prev, c);
          page.prev = c && last && !whole ? c.slice() : null;
          const rest = page.cut.end(whole);
          page.got += page.cut.takeRows();
          page.res = null;
          if (page.got < page.want && page.cut.rowsSeen === 0) throw new SplunkError("results page ended early", { transient: true });
          if (page.got < page.want) { page.resumed = true; return rest.length ? rest : new Uint8Array(0); }   // a short page: ask for the rest
          return rest.length ? rest : null;
        }
        const out = page.cut.push(value);
        page.got += page.cut.takeRows();
        if (page.cut.headerSeen && !page.cut.skip) page.hdr = true;
        return out;
      } catch (e) {
        page.idle?.done();
        const err = page.idle ? page.idle.why(e) : e;
        try { await page.res?.cancel(); } catch { /* gone */ }
        page.res = null;
        if (err?.name === "AbortError" || err?.code === "job_expired" || !isTransient(err) || page.tries >= this.pageRetries) throw err;
        this.spend(err);
        page.tries++;
        if (info) info.pageRetries++;
        page.resumed = true;
        let ms = retryWait(err, page.tries - 1, { backoffMs: this.backoffMs, capMs: Math.min(this.backoffCapMs, 16 * this.backoffMs), rand: this.rand });
        if (err?.status === 429 || err?.status === 503) ms = this.cool(ms, SplunkClient.waitCode(err));
        else this._wait(SplunkClient.waitCode(err), ms);
        this.onPageRetry?.(page, err);
        await sleep(ms, signal);
      }
    }
  }

  /** Resolve Splunk time modifiers to epoch seconds in the user's time zone. */
  async parseTimes(times, { signal } = {}) {
    const params = new URLSearchParams([...times.map((t) => ["time", String(t)]), ["output_mode", "json"], ["output_time_format", "%s.%Q"]]);
    const json = await this.request(this.ns("search/timeparser") + "?" + params, { signal });
    return times.map((t) => {
      const v = Number(json?.[String(t)]);
      if (!Number.isFinite(v)) throw new SplunkError(`Splunk could not parse the time "${t}"`);
      return v;
    });
  }
}

const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// rows of CSV text (quote-aware), for page accounting
export function countRows(text) {
  let n = 0, q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 34) q = !q;
    else if (c === 10 && !q) n++;
  }
  if (text.length && text.charCodeAt(text.length - 1) !== 10) n++;
  return n;
}

/** epoch seconds of a job's time field (ISO text or epoch), NaN when absent */
export function epochOfTime(v) {
  if (v === null || v === undefined || v === "") return NaN;
  const n = Number(v);
  if (Number.isFinite(n)) return n;
  const t = Date.parse(String(v));
  return Number.isFinite(t) ? t / 1000 : NaN;
}

/**
 * An AbortSignal that fires when a response is silent for `ms` (and with `outer`). wrap()
 * passes the body through, re-arming the timer on every chunk; why(e) turns our own abort into
 * a transient SplunkError (code "idle": a cut, retried), an outer abort stays an AbortError. The
 * idle time is measured between bytes of one response, never over a job's run time (R21).
 */
export function idleGuard(outer, ms) {
  const ctl = new AbortController();
  let timer = null, idled = false;
  const onOuter = () => ctl.abort(outer.reason);
  if (outer) { if (outer.aborted) ctl.abort(outer.reason); else outer.addEventListener("abort", onOuter, { once: true }); }
  const idleErr = () => new SplunkError(`no bytes for ${Math.round(ms / 1000)} s`, { transient: true, code: "idle" });
  const arm = () => {
    clearTimeout(timer);
    if (ms > 0) { timer = setTimeout(() => { idled = true; ctl.abort(new DOMException("idle", "AbortError")); }, ms); timer.unref?.(); }
  };
  arm();
  const done = () => { clearTimeout(timer); outer?.removeEventListener?.("abort", onOuter); };
  const why = (e) => (idled && !outer?.aborted ? idleErr() : e);
  return {
    signal: ctl.signal,
    done,
    why,
    get idled() { return idled; },
    wrap(body) {
      const r = body.getReader();
      return new ReadableStream({
        async pull(c) {
          try {
            const { value, done: d } = await r.read();
            if (d) { done(); c.close(); return; }
            arm();
            c.enqueue(value);
          } catch (e) { done(); throw why(e); }
        },
        cancel(reason) { done(); return r.cancel(reason); },
      });
    },
  };
}

/**
 * Cuts a CSV byte stream at row ends (quote-aware, CR LF or LF), so only whole rows go on:
 * push(bytes) → the complete rows so far (bytes, header dropped with skipHeader); takeRows() →
 * data rows since the last call; end() → the rest when the stream ended on a row without a line
 * end (a whole row: a finished response). A row cut by a reset is never passed on.
 */
export class RowCut {
  constructor({ skipHeader = false } = {}) {
    this.skip = skipHeader;
    this.carry = null;
    this.rows = 0;
    this.rowsSeen = 0;
    this.headerSeen = false;
  }
  push(b) {
    let buf = b;
    if (this.carry) { buf = new Uint8Array(this.carry.length + b.length); buf.set(this.carry); buf.set(b, this.carry.length); this.carry = null; }
    // the scan starts at a row start (the carry is the unfinished row), so outside quotes
    let q = false, last = -1, start = 0, n = 0;
    for (let i = 0; i < buf.length; i++) {
      const c = buf[i];
      if (c === 34) q = !q;
      else if (c === 10 && !q) {
        if (!this.headerSeen) { this.headerSeen = true; if (this.skip) start = i + 1; }
        else n++;
        last = i;
      }
    }
    if (last < 0) { this.carry = buf; return new Uint8Array(0); }
    if (last + 1 < buf.length) this.carry = buf.slice(last + 1);
    this.rows += n; this.rowsSeen += n;
    return buf.subarray(start, last + 1);
  }
  takeRows() { const n = this.rows; this.rows = 0; return n; }
  /** the unterminated carry as the last row (`whole`), or dropped as a cut row (`whole` false) */
  end(whole = true) {
    const c = this.carry; this.carry = null;
    if (!c || !c.length || !whole) return new Uint8Array(0);
    if (!this.headerSeen) { this.headerSeen = true; return this.skip ? new Uint8Array(0) : c; }
    this.rows++; this.rowsSeen++;
    const out = new Uint8Array(c.length + 1); out.set(c); out[c.length] = 10;
    return out;
  }
}
