// ContextFetcher (design ctx 4, 5, 7): the Splunk context searches of one page session, in the
// engine worker. Probes P1-P7 (cached 10 minutes, "Check now" re-runs them), the notable macro
// resolution and plan, the TERM canary, the TI range pull and pre-pass ([1a], [1b]) and the
// post-pass (notables, risk, threat_activity, TI display) in chunks with one split-retry, the
// job message mapping, the owner mapping (no owner name ever leaves here) and the result rows ->
// ctx_input v1. Every search text comes from ingest/context_spl.js, which interpolates only
// validated addresses, /16 buckets, field names and integers. Requests go to the same-origin
// SplunkClient in the webprint namespace only; nothing is cached across page sessions.

import { SplunkError, sleep } from "./rest.js";
import * as S from "./context_spl.js";
import * as C from "../engine/context.js";
import { sha256Str } from "../engine/hash.js";

export const PROBE_TTL_S = 600;
export const CANARY_TTL_S = 86400;
export const PREPASS_TIMEOUT_MS = 120000;
export const POLL_MAX_MS = 100000;   // <= auto_cancel / 3
export const CTX_RESULTS_PAGE = 50000; // the results endpoint's default maxresultrows (limits.conf)

/** A counting semaphore: the page's search-job slots, shared by the IR slices and the context jobs (UX23). */
export class Semaphore {
  constructor(n = 2) { this.n = Math.max(1, n | 0); this.used = 0; this.waiting = []; this.peak = 0; }
  get free() { return this.n - this.used; }
  async acquire(signal = null) {
    if (signal?.aborted) throw signal.reason ?? new DOMException("aborted", "AbortError");
    if (this.used < this.n) { this.used++; this.peak = Math.max(this.peak, this.used); return () => this._release(); }
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        const i = this.waiting.indexOf(w);
        if (i >= 0) { this.waiting.splice(i, 1); reject(signal.reason ?? new DOMException("aborted", "AbortError")); }
      };
      // the listener goes once the slot is given (a build's signal sees one wait per slice)
      const w = { go: () => { signal?.removeEventListener?.("abort", onAbort); this.used++; this.peak = Math.max(this.peak, this.used); resolve(() => this._release()); } };
      this.waiting.push(w);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }
  _release() { this.used--; const w = this.waiting.shift(); if (w) w.go(); }
  async run(fn, signal = null) { const rel = await this.acquire(signal); try { return await fn(); } finally { rel(); } }
}

/** An error of one context job: {reason, partial} carry the classification of section 4. */
export class ContextError extends Error {
  constructor(reason, message = null, extra = {}) { super(message || reason); this.name = "ContextError"; this.reason = reason; Object.assign(this, extra); }
}

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const content = (json) => (isObj(json?.entry?.[0]?.content) ? json.entry[0].content : {});
const aclOf = (json) => { const a = json?.entry?.[0]?.acl || {}; return { app: typeof a.app === "string" ? a.app : null, sharing: typeof a.sharing === "string" ? a.sharing : null }; };
const epoch = (t) => { if (t === null || t === undefined || t === "") return null; const n = Number(t); if (Number.isFinite(n)) return n; const d = Date.parse(t); return Number.isFinite(d) ? d / 1000 : null; };
const truthy = (v) => v === true || v === 1 || v === "1" || v === "true";

/** The variant from P3's lookup attributes (C5): A2 only with no match_type, time_field or filter and max_matches unset or >= 2. */
export function variantOf(lookup) {
  const mm = lookup?.max_matches;
  const mmOk = mm === null || mm === undefined || mm === "" || Number(mm) >= 2;
  return !lookup?.match_type && !lookup?.time_field && !lookup?.filter && mmOk ? "A2" : "C";
}

/** The macro chain digest (names and acl only: definition text is never kept, C1). */
export const chainDigest = (names) => sha256Str(JSON.stringify(names));

export class ContextFetcher {
  /**
   * client: a SplunkClient (same origin, webprint namespace); user: the Splunk user name (only
   * compared with owners, never stored); semaphore: the shared job slots; now(): epoch seconds.
   */
  constructor({ client, user = null, semaphore = null, now = () => Date.now() / 1000, log = () => {}, pollMs = 750, timeoutMs = PREPASS_TIMEOUT_MS } = {}) {
    if (!client) throw new Error("ContextFetcher needs a Splunk client");
    this.client = client;
    this.user = typeof user === "string" && user && user !== "anonymous" ? user : null;
    this.sem = semaphore || new Semaphore(2);
    this.now = now;
    this.log = log;
    this.pollMs = Math.min(pollMs, POLL_MAX_MS);
    this.timeoutMs = timeoutMs;
    this.probed = null;
    this.canary = new Map();      // `${es.version}|${chain digest}` -> {at, plan, term_check}
    this.jobs = 0;
  }

  // ------------------------------------------------------------------------- REST (probes)

  url(path) { return `${this.client.base}${path}`; }

  /** A REST GET in the webprint namespace: {status, json} (404/403 are answers, not errors). */
  async get(path, signal) {
    const sep = path.includes("?") ? "&" : "?";
    try {
      return { status: 200, json: await this.client.request(`${this.url(path)}${sep}output_mode=json`, { signal }) };
    } catch (e) {
      if (e instanceof SplunkError && [401, 403, 404].includes(e.status)) {
        if (e.status === 401) throw new ContextError("session_expired");
        return { status: e.status, json: null };
      }
      throw e;
    }
  }

  // ------------------------------------------------------------------------- jobs (4)

  /**
   * One context search as a job (exec_mode normal, ttl 300, auto_cancel 300): polled until done,
   * its messages classified, its JSON results read, the job deleted. "Job not found" while
   * polling is retried once, then `interrupted`. → {rows, cls, earliest}
   */
  async job(search, { earliest = null, latest = null, signal = null, timeoutMs = null, retried = false } = {}) {
    const ctl = new AbortController();
    const stop = () => ctl.abort(signal?.reason);
    signal?.addEventListener("abort", stop, { once: true });
    const tmo = timeoutMs ? setTimeout(() => ctl.abort(new ContextError("timeout")), timeoutMs) : null;
    const rel0 = await this.sem.acquire(ctl.signal);
    let held = true;
    const rel = () => { if (held) { held = false; rel0(); } };
    let sid = null;
    try {
      this.jobs++;
      sid = await this.client.createJob(search, { earliest, latest, ttl: S.CTX_JOB.ttl, autoCancel: S.CTX_JOB.auto_cancel, signal: ctl.signal });
      let st;
      for (;;) {
        try { st = await this.client.jobStatus(sid, { signal: ctl.signal }); } catch (e) {
          if (e instanceof SplunkError && e.status === 404) {
            if (retried) throw new ContextError("interrupted", "the search job was not found");
            rel(); clearTimeout(tmo);
            return this.job(search, { earliest, latest, signal, timeoutMs, retried: true });
          }
          if (e instanceof SplunkError && e.status === 401) throw new ContextError("session_expired");
          throw e;
        }
        const failed = truthy(st.isFailed) || st.dispatchState === "FAILED";
        if (failed) {
          const cls = S.classifyJob(st.messages || [], true);
          throw new ContextError(cls.reason || "error", null, { cls });
        }
        if (truthy(st.isDone) || st.dispatchState === "DONE") break;
        await sleep(this.pollMs, ctl.signal);
      }
      const cls = S.classifyJob(st.messages || [], false);
      if (cls.status === "error") throw new ContextError(cls.reason || "error", null, { cls });
      return { rows: await this.results(sid, st, ctl.signal), cls, earliest: epoch(st.earliestTime) };
    } catch (e) {
      if (ctl.signal.aborted && ctl.signal.reason instanceof ContextError) throw ctl.signal.reason;
      if (e instanceof SplunkError && e.status === 401) throw new ContextError("session_expired");
      if (e instanceof SplunkError && e.status === 403) throw new ContextError("no_access");
      throw e;
    } finally {
      clearTimeout(tmo);
      signal?.removeEventListener("abort", stop);
      if (sid) this.client.deleteJob(sid).catch(() => {});
      rel();
    }
  }

  /**
   * Every result row of a finished job. The results endpoint returns at most maxresultrows
   * (50,000 by default) per request whatever `count` asks, so the rows are read in pages, as the
   * IR path does (rest.js pageSize), until resultCount rows or a short page. The pre-pass can
   * return 74,004 rows and its guard sentinel sorts last (F1).
   */
  async results(sid, st, signal) {
    const page = Math.max(1, Math.min(CTX_RESULTS_PAGE, Number(this.client.pageSize) || CTX_RESULTS_PAGE));
    const want = Number(st?.resultCount);
    const total = Number.isFinite(want) && want >= 0 ? want : null;
    const rows = [];
    for (;;) {
      const res = await this.client.request(this.client.ns(`search/v2/jobs/${encodeURIComponent(sid)}/results`),
        { params: { output_mode: "json", offset: String(rows.length), count: String(page) }, signal });
      const got = Array.isArray(res?.results) ? res.results : [];
      rows.push(...got);
      // with resultCount known, a page shorter than asked (a site maxresultrows below 50,000) is
      // not the end; without it, a short page is
      if (!got.length || (total !== null ? rows.length >= total : got.length < page)) break;
    }
    return rows;
  }

  // ------------------------------------------------------------------------- probes (4)

  /** P1-P7: {at, es, macro, lookup, variant, indexes, retention, kv, ti, notables, risk, threat_activity} */
  async probe({ force = false, signal = null, settings = C.DEFAULTS } = {}) {
    const now = this.now();
    if (!force && this.probed && now - this.probed.at < PROBE_TTL_S) return this.probed;
    const R = S.probeRequests();
    const out = { at: now, es: { present: false, version: null }, macro: null, lookup: null, variant: null, indexes: {}, retention: {},
      kv: null, kv_bare_rows: null, sources: {} };
    // P1
    const p1 = await this.get(R.P1.get, signal);
    if (p1.status === 200) out.es = { present: true, version: typeof content(p1.json).version === "string" ? content(p1.json).version : null };
    // P2: the notable macro chain, depth <= 3; names and acl only
    out.macro = await this.macroChain(signal, settings.notable_mode);
    // P3
    const p3 = await this.get(R.P3.get, signal);
    if (p3.status === 200) {
      const c = content(p3.json), acl = aclOf(p3.json);
      const fl = (typeof c.fields_list === "string" ? c.fields_list.split(",") : Array.isArray(c.fields_list) ? c.fields_list : [])
        .map((x) => String(x).trim()).filter((x) => /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(x));
      const mm = c.max_matches === undefined || c.max_matches === null || c.max_matches === "" ? null : Number(c.max_matches);
      out.lookup = { match_type: c.match_type ? String(c.match_type).slice(0, 64) : null, time_field: c.time_field ? String(c.time_field).slice(0, 64) : null,
        max_matches: Number.isFinite(mm) ? mm : null, filter: !!c.filter, case_sensitive_match: c.case_sensitive_match === undefined ? null : truthy(c.case_sensitive_match),
        fields: fl, acl_app: acl.app, acl_sharing: acl.sharing };
      out.variant = variantOf(out.lookup);
    }
    // P4, P5, P6 (P7 only for variant C)
    const tryJob = async (q) => { try { return await this.job(q, { signal }); } catch (e) { if (e.name === "AbortError") throw e; return { error: e.reason || "error" }; } };
    const p4 = await tryJob(R.P4.search);
    for (const r of p4.rows || []) if (typeof r.index === "string") out.indexes[r.index] = true;
    const p6 = await tryJob(R.P6.search);
    for (const r of p6.rows || []) if (typeof r.index === "string" && epoch(r.t) !== null) out.retention[r.index] = epoch(r.t);
    let tiWhy = null;
    if (!out.lookup) tiWhy = "no_lookup";
    else if (out.lookup.acl_sharing === "app" && out.lookup.acl_app !== "webprint") tiWhy = "not_shared";
    else {
      const p5 = await tryJob(R.P5.search);
      if (p5.error) tiWhy = p5.error === "no_lookup" ? "no_lookup" : p5.error;
      else if (!Number(p5.rows?.[0]?.n)) tiWhy = "empty";
      out.kv = !tiWhy;
      if (!tiWhy && out.variant === "C") {
        const p7 = await tryJob(S.probeRequests("C").P7.search);
        const n = Number(p7.rows?.[0]?.n);
        out.kv_bare_rows = Number.isFinite(n) ? n : null;
        if (Number.isFinite(n) && n > S.CTX_TI_UNION_MAX) tiWhy = "too_large";
      }
    }
    const idx = (name) => (out.indexes[name] ? null : "no_index");
    out.sources = { ti: tiWhy ? { status: "not_available", reason: tiWhy } : { status: "ok", reason: null },
      notables: idx("notable") ? { status: "not_available", reason: "no_index" } : { status: "ok", reason: null },
      risk: idx("risk") ? { status: "not_available", reason: "no_index" } : { status: "ok", reason: null },
      threat_activity: idx("threat_activity") ? { status: "not_available", reason: "no_index" } : { status: "ok", reason: null } };
    if (out.macro?.acl_sharing === "app" && out.macro.acl_app && out.macro.acl_app !== "webprint") out.macro.not_shared = true;
    this.probed = out;
    return out;
  }

  /** P2: {names, plan, first, digest, acl_app, acl_sharing}; the definition texts are only matched. */
  async macroChain(signal, mode = "auto") {
    if (mode === "raw") return { names: [], plan: "raw", first: "unknown", digest: chainDigest([]), acl_app: null, acl_sharing: null };
    const defs = [], names = ["notable"];
    let r = await this.get(S.macroGet("notable"), signal);
    if (r.status === 404) return { names: [], plan: "raw", first: "missing", digest: chainDigest([]), acl_app: null, acl_sharing: null };
    if (r.status === 403) {
      // no list_all_objects: ask the parser (POST) whether the macro is readable at all. Its text
      // is expanded, so the prefix form cannot be told: a readable macro gets plan single, a
      // macro that "cannot be found" gets raw (docker e2e, design ctx 14.3)
      const P2 = S.probeRequests().P2;
      let pj = null, missing = false;
      try {
        pj = await this.client.request(this.url(P2.parser), { method: "POST", form: { q: P2.parser_q, parse_only: "t", output_mode: "json" }, signal, retry: false });
      } catch (e) {
        if (e instanceof SplunkError && e.status === 401) throw new ContextError("session_expired");
        if (e.name === "AbortError") throw e;
        missing = e instanceof SplunkError && e.status === 400 && S.classifyJob((e.messages || []).map((t) => ({ type: "FATAL", text: String(t) })), true).reason === "no_macro";
      }
      const cmd = pj?.commands?.[0];
      const ok = !!cmd && typeof cmd.command === "string" && typeof cmd.rawargs === "string";
      if (missing) return { names: [], plan: "raw", first: "missing", digest: chainDigest([]), acl_app: null, acl_sharing: null };
      return { names: ["notable"], plan: "single", first: ok ? "parser" : "unknown", digest: chainDigest(["notable", ok ? "parser" : "unknown"]), acl_app: null, acl_sharing: null };
    }
    const acl = aclOf(r.json);
    defs.push(typeof content(r.json).definition === "string" ? content(r.json).definition : "");
    for (let d = 0; d < S.CTX_MACRO_DEPTH; d++) {
      const next = S.macroNext(defs[defs.length - 1]);
      if (!next) break;
      names.push(next);
      r = await this.get(S.macroGet(next), signal);
      defs.push(r.status === 200 && typeof content(r.json).definition === "string" ? content(r.json).definition : null);
      if (r.status !== 200) break;
    }
    const plan = S.macroPlan(defs, mode);
    const first = plan === "prefix_search" ? "search_index_notable" : plan === "prefix_pipe" ? "index_notable" : "other";
    return { names, plan, first, digest: chainDigest(names.map((n, i) => (i === 0 ? [n, acl.app, acl.sharing] : n))), acl_app: acl.app, acl_sharing: acl.sharing };
  }

  // ------------------------------------------------------------------------- [1a] [1b] TI feed

  /**
   * The TI part of the input: the range pull (5.2) then the pre-pass (5.3) in sequence, each
   * with a 120 s timeout. `mode` is the settings' ti_mode; display mode only pulls the ranges
   * here (the exact rows come with the post-pass).
   */
  async ti({ settings, window, target = null, probe, signal = null } = {}) {
    const mode = settings.ti_mode;
    const base = { status: "off", reason: "disabled", message: null, partial: [], mode, variant: probe?.variant || null };
    if (mode === "off" || !settings.enabled) return base;
    const avail = probe?.sources?.ti;
    if (!avail || avail.status !== "ok") return { ...base, status: "not_available", reason: avail?.reason || "no_lookup" };
    const lk = probe.lookup;
    const out = { ...base, status: "ok", reason: null, lookup: lk, kv_bare_rows: probe.kv_bare_rows != null ? String(probe.kv_bare_rows) : null,
      exact: [], ranges: [], guard: { rows: [], truncated: false }, truncated: { exact: false, xff: false, read: false }, window_total: "0" };
    try {
      const rp = await this.job(S.tiRangeSearch(lk.fields), { signal, timeoutMs: this.timeoutMs });
      out.ranges = rp.rows.map((r) => { const o = {}; for (const k of ["ip", "threat_key", "description", "weight", "disabled", "time"]) if (typeof r[k] === "string") o[k] = r[k]; return o; });
      if (rp.cls.status === "partial") out.partial.push(...rp.cls.partial);
      if (mode === "feed") {
        const [b16, btrunc, hasV6] = S.b16Buckets(out.ranges);
        const q = S.tiPrepassSearch(probe.variant, b16, hasV6, lk.fields, { target: settings.targeted && target?.length ? target : null });
        const pp = await this.job(q, { earliest: window[0], latest: window[1], signal, timeoutMs: this.timeoutMs });
        const sp = S.prepassSplit(pp.rows, probe.variant);
        Object.assign(out, { exact: sp.exact, window_total: sp.window_total, read_rows: sp.read_rows,
          guard: { rows: sp.guard.rows, truncated: sp.guard.truncated || btrunc }, truncated: sp.truncated });
        if (probe.variant === "C" && sp.read_rows !== null && probe.kv_bare_rows !== null && Number(sp.read_rows) < probe.kv_bare_rows) {
          out.truncated.read = true; out.partial.push("read_truncated");
        }
        if (pp.cls.status === "partial") out.partial.push(...pp.cls.partial);
      }
    } catch (e) {
      if (e.name === "AbortError") throw e;
      return { ...out, status: "error", reason: e.reason || "error", exact: [], guard: { rows: [], truncated: false } };
    }
    if (probe.variant === "C" && lk.filter) out.partial.push("lookup_filter_ignored");
    out.partial = [...new Set(out.partial)];
    if (out.partial.length) out.status = "partial";
    return out;
  }

  // ------------------------------------------------------------------------- [3] post-pass

  /** Chunked searches of one source with the truncation split-retry (C9): {rows, failed, truncated, chunks, warnings, status_unknown, earliest} */
  async chunks(scopeIps, settings, build, { earliest, latest, signal, toRows }) {
    const acc = { rows: [], failed: [], truncated: [], chunks: 0, warnings: [], status_unknown: false, earliest: null, partial: new Set() };
    const one = async (kind, ips, depth) => {
      const q = kind === "v4" ? build({ v4: ips }) : build({ v6: ips });
      let res;
      try { res = await this.job(q, { earliest, latest, signal }); } catch (e) {
        if (e.name === "AbortError" || ["session_expired", "no_macro"].includes(e.reason)) throw e;
        if (depth === 0) return one(kind, ips, 1);          // one retry of a failed chunk
        acc.failed.push(...ips); acc.partial.add("failed"); return;
      }
      acc.chunks++;
      const cut = S.truncatedIps(res.rows, ips);
      if (cut.length) {
        if (depth === 0 && ips.length > 1) {
          const keep = res.rows.slice(0, S.CTX_NB_ROWS_MAX).filter((r) => !cut.includes(r.wp_ip));
          acc.rows.push(...toRows(keep));
          const h = Math.ceil(cut.length / 2);
          await one(kind, cut.slice(0, h), 1);
          if (cut.length > h) await one(kind, cut.slice(h), 1);
          return;
        }
        acc.truncated.push(...cut); acc.partial.add("truncated");
        acc.rows.push(...toRows(res.rows.slice(0, S.CTX_NB_ROWS_MAX).filter((r) => !cut.includes(r.wp_ip))));
      } else acc.rows.push(...toRows(res.rows));
      if (res.cls.status === "partial") { acc.partial.add("warnings"); acc.warnings.push("warnings"); }
      if (res.cls.status_unknown) acc.status_unknown = true;
      if (res.earliest !== null && (acc.earliest === null || res.earliest > acc.earliest)) acc.earliest = res.earliest;
    };
    for (const [kind, ips] of S.splitScope(scopeIps, settings.chunk)) await one(kind, ips, 0);
    return acc;
  }

  /** The envelope of a post-pass source from its chunks. */
  env(acc, extra, requestedEarliest, retention) {
    const eff = Math.max(acc.earliest ?? 0, retention ?? 0) || null;
    const partial = [...acc.partial];
    if (eff !== null && requestedEarliest !== null && eff > requestedEarliest + 60) partial.push("lookback_clamped");
    return { status: partial.length ? "partial" : "ok", reason: null, message: null, partial, chunks: String(acc.chunks),
      // addresses still cut after the split-retry go to failed_ips (reason truncated, partial
      // "truncated"): their rows are incomplete, so they are never shown as 0 (design 5.5, UX26)
      failed_ips: [...new Set([...acc.failed, ...acc.truncated])], truncated_ips: String(acc.truncated.length), effective_earliest: eff !== null ? String(Math.floor(eff)) : null,
      warnings: acc.warnings.slice(0, 4), ...extra };
  }

  /** The TERM canary (C3): [plan, term_check], cached 24 h per (ES version, chain digest). */
  async canaryCheck(plan, scopeIps, settings, probe, { earliest, signal }) {
    if (!["prefix_search", "prefix_pipe", "raw"].includes(plan)) return [plan, "skipped"];
    const v4 = scopeIps.filter((a) => !a.includes(":"));
    if (!v4.length) return [plan, "skipped"];
    const key = `${probe.es?.version || ""}|${probe.macro?.digest || ""}|${plan}`;
    const hit = this.canary.get(key);
    if (hit && this.now() - hit.at < CANARY_TTL_S) return [hit.plan, hit.term_check];
    const [a, b] = S.canarySearches(plan, v4, settings.notable_fields);
    const count = (rows) => Object.fromEntries((rows || []).filter((r) => typeof r.wp_ip === "string").map((r) => [r.wp_ip, Number(r.n) || 0]));
    const [x, y] = await Promise.all([this.job(a, { earliest, latest: "now", signal }), this.job(b, { earliest, latest: "now", signal })]);
    const [p, tc] = S.canaryPlan(plan, count(x.rows), count(y.rows));
    this.canary.set(key, { at: this.now(), plan: p, term_check: tc });
    return [p, tc];
  }

  /** The post-pass sources over the scope: {notables, risk, threat_activity, ti (display mode)} */
  async postpass({ scopeIps, settings, window, probe, signal = null, tiInput = null } = {}) {
    const [S0, E0] = window.map((x) => Math.floor(Number(x)));
    const earliest = S0 - settings.lookback_days * 86400;
    const out = {};
    const off = { status: "off", reason: "disabled" };
    // notables
    if (!settings.enabled || !settings.notables) out.notables = off;
    else if (probe.sources.notables.status !== "ok") out.notables = { ...probe.sources.notables };
    else if (!scopeIps.length) out.notables = { status: "ok", reason: null, rows: [], mode: probe.macro?.plan === "raw" ? "raw" : "macro", plan: probe.macro?.plan || "raw", chunks: "0", failed_ips: [], truncated_ips: "0", warnings: [] };
    else {
      let plan = settings.notable_mode === "raw" ? "raw" : probe.macro?.plan || "raw";
      let termCheck = "skipped";
      try { [plan, termCheck] = await this.canaryCheck(plan, scopeIps, settings, probe, { earliest, signal }); } catch (e) { if (e.name === "AbortError") throw e; termCheck = "inconclusive"; }
      const run = (pl) => this.chunks(scopeIps, settings, ({ v4, v6 }) => S.notablesSearch(pl, settings.notable_fields, S0, E0, { v4, v6 }),
        { earliest, latest: "now", signal, toRows: (rows) => S.notableRows(rows, this.user) });
      let acc;
      try { acc = await run(plan); } catch (e) {
        if (e.name === "AbortError") throw e;
        if (e.reason === "no_macro" && plan !== "raw") { plan = "raw"; acc = await run(plan); }    // retry once in raw mode
        else { acc = null; out.notables = { status: "error", reason: e.reason || "error" }; }
      }
      if (acc) {
        const env = this.env(acc, { mode: plan === "raw" ? "raw" : "macro", plan, term_check: termCheck, status_unknown: acc.status_unknown, rows: acc.rows },
          earliest, probe.retention?.notable ?? null);
        if (plan === "noterm") { env.partial = [...new Set([...env.partial, "noterm"])]; env.status = "partial"; }
        out.notables = env;
      }
    }
    // risk
    if (!settings.enabled || !settings.risk) out.risk = off;
    else if (probe.sources.risk.status !== "ok") out.risk = { ...probe.sources.risk };
    else {
      try {
        const acc = scopeIps.length ? await this.chunks(scopeIps, settings, ({ v4, v6 }) => S.riskSearch(settings.risk_fields, S0, { v4, v6 }),
          { earliest, latest: "now", signal, toRows: S.riskRows }) : { rows: [], failed: [], truncated: [], chunks: 0, warnings: [], partial: new Set(), earliest: null };
        out.risk = this.env(acc, { rows: acc.rows }, earliest, probe.retention?.risk ?? null);
      } catch (e) { if (e.name === "AbortError") throw e; out.risk = { status: "error", reason: e.reason || "error" }; }
    }
    // threat_activity (default off)
    if (!settings.enabled || !settings.threat_activity) out.threat_activity = off;
    else if (probe.sources.threat_activity.status !== "ok") out.threat_activity = { ...probe.sources.threat_activity };
    else {
      try {
        const acc = scopeIps.length ? await this.chunks(scopeIps, settings, ({ v4, v6 }) => S.threatActivitySearch({ v4, v6 }),
          { earliest, latest: "now", signal, toRows: S.activityRows }) : { rows: [], failed: [], truncated: [], chunks: 0, warnings: [], partial: new Set(), earliest: null };
        out.threat_activity = this.env(acc, { rows: acc.rows }, earliest, null);
      } catch (e) { if (e.name === "AbortError") throw e; out.threat_activity = { status: "error", reason: e.reason || "error" }; }
    }
    // TI display mode: one job for every scope address (5.4)
    if (tiInput && tiInput.mode === "display" && ["ok", "partial"].includes(tiInput.status) && scopeIps.length) {
      try {
        const res = await this.job(S.tiDisplaySearch(probe.variant, scopeIps, probe.lookup.fields), { signal });
        out.ti = { ...tiInput, exact: S.prepassSplit(res.rows.map((r) => ({ ...r, wp_pri: "0", wp_total: "0" })), probe.variant).exact };
      } catch (e) { if (e.name === "AbortError") throw e; out.ti = { ...tiInput, status: "error", reason: e.reason || "error" }; }
    }
    return out;
  }
}

/** A ctx_input v1 from its parts (settings are stored as given: the CLI re-validates them). */
export function makeInput({ settings, es, window, fetchWindow, fetchedAt, target = null, scopeIps = [], ti = null, post = {} }) {
  const inp = { format: C.CTX_INPUT_FORMAT, version: C.CTX_INPUT_VERSION, fetched_at: fetchedAt, settings: { ...settings },
    es: { present: !!es?.present, version: es?.version ?? null }, window: [...window], fetch_window: [...fetchWindow],
    target: target && target.length ? [...target] : null, scope_ips: [...scopeIps] };
  inp.ti = post.ti || ti || { status: "off", reason: "disabled", mode: settings.ti_mode };
  for (const k of ["notables", "risk", "threat_activity"]) if (post[k]) inp[k] = post[k];
  return inp;
}

/** The cache key of a source's result (C22): kind, fetch window, target, the search settings, ES, variant, plan, lookup, chain, scope. */
export function cacheKey(kind, { fetchWindow, target, settings, probe, scopeIps }) {
  const ss = Object.fromEntries(C.SEARCH_SETTINGS.map((k) => [k, settings[k]]));
  return sha256Str(JSON.stringify([kind, fetchWindow, target || null, ss, probe?.es?.version || null, probe?.variant || null,
    probe?.macro?.plan || null, probe?.lookup || null, probe?.macro?.digest || null, C.scopeDigest(scopeIps || [])]));
}
