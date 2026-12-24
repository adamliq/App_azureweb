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
//
// No server-side component; no other origin is ever contacted (the base path is relative).

export function csrfFromCookie(cookie, port) {
  const re = port ? new RegExp(`(?:^|; )splunkweb_csrf_token_${port}=([^;]*)`) : /(?:^|; )splunkweb_csrf_token_\d+=([^;]*)/;
  const m = String(cookie || "").match(re);
  return m ? decodeURIComponent(m[1]) : null;
}

export class SplunkError extends Error {
  constructor(message, { status, messages, finalized = false, job = null, transient = false } = {}) {
    super(message);
    this.name = "SplunkError";
    this.status = status;
    this.messages = messages || [];
    this.finalized = finalized;   // the job was stopped early (disk quota, time limit, a user)
    this.job = job;
    this.transient = transient;
  }
}

export const sleep = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) { reject(signal.reason ?? new DOMException("aborted", "AbortError")); return; }
  const t = setTimeout(resolve, ms);
  signal?.addEventListener("abort", () => { clearTimeout(t); reject(signal.reason ?? new DOMException("aborted", "AbortError")); }, { once: true });
});

function messagesOf(json) {
  const m = json?.messages || json?.entry?.[0]?.content?.messages || [];
  return m.map((x) => `${x.type}: ${x.text}`);
}

export function isTransient(e) {
  if (!e || e.name === "AbortError") return false;
  if (e instanceof TypeError) return true;                 // fetch: network failure
  if (e.transient) return true;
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
                pollMs = 750, pagesInFlight = 2, irPageSize = null } = {}) {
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
        await sleep(this.backoffMs * 2 ** attempt, signal);
      }
    }
  }

  async _fail(res, method, url) {
    const text = await res.text().catch(() => "");
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON error page */ }
    const msgs = messagesOf(json);
    const hint = res.status === 401 || res.status === 403 ? " (your Splunk session may have expired - log in again and reload this page)" : "";
    return new SplunkError(`Splunk REST ${method} ${url} failed: HTTP ${res.status}${msgs.length ? ` - ${msgs.join("; ")}` : ""}${hint}`,
      { status: res.status, messages: msgs });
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
    const res = await this.raw(this.ns("search/v2/jobs/export"), { method: "POST", form, signal });
    if (!res.body) throw new SplunkError("Splunk export returned no body", { transient: true });
    return res.body;
  }

  // -------------------------------------------------------------------------------- jobs

  async createJob(search, { earliest, latest, ttl = 900, autoCancel = 120, signal } = {}) {
    const form = { search: searchText(search), output_mode: "json", ttl: String(ttl), exec_mode: "normal",
                   auto_cancel: String(autoCancel) };
    if (earliest !== null && earliest !== undefined && earliest !== "") form.earliest_time = String(earliest);
    if (latest !== null && latest !== undefined && latest !== "") form.latest_time = String(latest);
    // not retried: a lost reply could leave a second job behind (auto_cancel reaps it)
    const json = await this.request(this.ns("search/jobs"), { method: "POST", form, signal, retry: false });
    if (!json?.sid) throw new SplunkError("Splunk did not return a search id", { messages: messagesOf(json) });
    return json.sid;
  }

  async jobStatus(sid, { signal } = {}) {
    const json = await this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}`), { params: { output_mode: "json" }, signal });
    return json?.entry?.[0]?.content || {};
  }

  static jobWarnings(c) {
    const out = [];
    if (c.isFinalized === true || c.isFinalized === "1") out.push("The search was finalized (stopped early) - results cover only part of the time range.");
    for (const m of c.messages || []) {
      const type = String(m.type || "").toUpperCase();
      if (type === "ERROR" || type === "FATAL" || type === "WARN") out.push(`${type}: ${m.text}`);
    }
    return out;
  }

  /** Poll until done; failed jobs throw; finalized jobs throw with finalized=true. */
  async waitForJob(sid, { onProgress, signal, stopIfFinalized = true } = {}) {
    for (;;) {
      const c = await this.jobStatus(sid, { signal });
      onProgress?.({ sid, state: c.dispatchState, progress: Number(c.doneProgress || 0),
                     events: Number(c.eventCount || 0), results: Number(c.resultCount || 0) });
      const msgs = (c.messages || []).map((m) => `${m.type}: ${m.text}`);
      if (c.isFailed === true || c.isFailed === "1" || c.dispatchState === "FAILED") {
        throw new SplunkError(`search failed${msgs.length ? `: ${msgs.join("; ")}` : ""}`, { messages: msgs, job: c });
      }
      if (stopIfFinalized && (c.isFinalized === true || c.isFinalized === "1" || c.dispatchState === "FINALIZING")) {
        throw new SplunkError(`search was finalized before it finished${msgs.length ? `: ${msgs.join("; ")}` : ""}`,
          { messages: msgs, finalized: true, job: c });
      }
      if (c.isDone === true || c.isDone === "1" || c.dispatchState === "DONE") return c;
      await sleep(this.pollMs, signal);
    }
  }

  async deleteJob(sid) {
    try {
      await this.request(this.ns(`search/jobs/${encodeURIComponent(sid)}`), { method: "DELETE", retry: false });
    } catch { /* best effort: ttl and auto_cancel reap it */ }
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
