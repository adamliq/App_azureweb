// SplunkSource (splunk/DESIGN.md sections 6 and 7.1): census → skew → slices, each slice's IR
// streamed from search/v2/jobs/export, or from a search job when export does not work here.
//
// 0.1.8 (design section 6): the IR slices run as normal search jobs (irJobs), paged as bytes with
// the idle guard; their size and the concurrency come from the user's role quotas (quota.js,
// read at plan time, cached for 10 minutes); the pad only at block edges (edgePad); baselines
// run the k probe too; cleanup() deletes every job of the build still alive.
import { SplunkClient, SplunkError, isTransient } from "./rest.js";
import { readQuota, jobSizing, quotaFacts, diskFitsMinSlice, diskFullText, JOBS } from "./quota.js";
import { irSearch, censusSearch, extrasCensusSearch, skewSearch, parseCensus, parseSkew, padFromSkew, PAD_DEFAULT,
  kProbeSearch, parseKProbe, kOf, fineCensusSearch, parseFineCensus } from "./spl.js";
import { makePlan, applyLimit, DEFAULTS, BB } from "./plan.js";
import { readAll } from "./gunzip.js";
import { sha256Str } from "../engine/hash.js";
import { canonical } from "../engine/pyjson.js";
import { sleep } from "./rest.js";

/** The most a small search (census, skew, k probe) may return (O13): a census is a few KB a day */
export const SMALL_MAX = 16 * 2 ** 20;

const dec = new TextDecoder();

export class SplunkSource {
  /**
   * @param {object} o
   *   client: a SplunkClient (or {splunkdPath, csrf, app, user, fetchImpl} to make one)
   *   macros: generated macro definitions to inline (docker tests; the app uses its macros.conf)
   *   mode: "export" (default; falls back to jobs) | "job"
   *   padOverride: seconds, replacing the default pad (3600)
   *   cisa: false runs the `_nocisa` IR searches (app setting cisa = off, design 11.4)
   *   plan options: sliceRows (default by purpose: plan.js DEFAULTS), blockHours, idleGap, seed
   */
  constructor(o = {}) {
    this.kind = "splunk";
    this.client = o.client instanceof SplunkClient ? o.client : new SplunkClient(o.client || {});
    this.macros = o.macros || null;
    this.mode = o.mode || "export";
    this.padOverride = o.padOverride ?? null;
    this.cisa = o.cisa !== false;
    // the marks-only sources (AKS audit, DNS): read only when Settings turns them on (R41)
    this.marks = o.marks === true;
    // sliceRows unset: the plan's default for its purpose (DEFAULTS.sliceRows, liveSliceRows live)
    this.planOpts = { ...(o.sliceRows ? { sliceRows: o.sliceRows } : {}), blockHours: o.blockHours ?? DEFAULTS.blockHours,
                      idleGap: o.idleGap ?? DEFAULTS.idleGap, seed: o.seed ?? DEFAULTS.seed,
                      ...(o.limitRows ? { limitRows: o.limitRows } : {}),
                      // 0.1.9: false plans a baseline as one block (0.1.8's kept set; tests and tools)
                      ...(o.cells === false ? { cells: false } : {}) };
    // the k probe before every live and targeted plan (PERFORMANCE.md "Memory guard"); false
    // skips it. A baseline plan never probes: its blocks stay those of one row per census event
    // (or the k measured from an earlier fetch), so the default baseline sample is unchanged
    this.probeK = o.probeK !== false;
    this.rowsPerEvent = 1;
    // the job path (0.1.8): IR slices as normal jobs (the IR search ends in table | append, so
    // export sends nothing until the search is done and an idle-cutting proxy drops it)
    this.irJobs = o.irJobs !== false;
    this.edgePad = o.edgePad !== false;
    // the SPL window clause (D3): "off" | "sampled" (default: sampled baselines only) | "on"
    // null: the planner's default (0.1.9 D2: "on" for a baseline)
    this.windowPushdown = BB.window_pushdown.includes(o.windowPushdown) ? o.windowPushdown : null;
    this.now = typeof o.now === "function" ? o.now : () => Date.now();
    this.minSlice = o.minSlice ?? 10;
    // the quota: read from the role endpoints (o.quota: a fixed record, tests; false: no read,
    // the "user" defaults); cached per source for quotaCacheMs
    this.quotaOpt = o.quota ?? null;
    this.quotaCacheMs = o.quotaCacheMs ?? JOBS.QUOTA_CACHE_S * 1000;
    this.quota = null;
    // bytes of a row as sent and as held on the search head's disk (measured after the first
    // slice; the next plan sizes its slices with them)
    this.bytesPerRow = o.bytesPerRow ?? null;
    this.diskBytesPerRow = o.diskBytesPerRow ?? null;
    this.rowsPerSec = null;
    this.jobTtl = o.jobTtl ?? JOBS.JOB_TTL_S;
    this.jobAutoCancel = o.jobAutoCancel ?? JOBS.JOB_AUTO_CANCEL_S;
    this.nonce = null;
    this.seq = 0;
    this.log = o.log || (() => {});
    this.fallbackReason = null;
  }

  /** Text of a small search (census, skew), through export or a job like the slices. */
  async _small(search, { earliest, latest, signal } = {}) {
    if (this.mode === "export") {
      try {
        return dec.decode(await readAll(await this.client.exportCsv(search, { earliest, latest, signal }), { max: SMALL_MAX }));
      } catch (e) {
        // R21: a reporting search sends nothing until it is done, so a 25 s idle trip is expected
        // on big windows: this search runs as a job at once (not a retry, not a fault), the
        // aborted export is closed (Splunk cancels it); the session stays on export
        if (e?.code === "idle" && e?.name !== "AbortError") {
          this.client._wait("queued", this.client.idleMs);
          return dec.decode(await readAll(this.client.jobCsv(search, { earliest, latest, signal }), { max: SMALL_MAX }));
        }
        if (!this._fallback(e)) throw e;
      }
    }
    return dec.decode(await readAll(this.client.jobCsv(search, { earliest, latest, signal }), { max: SMALL_MAX }));
  }

  /** The role quota (cached; refresh: read again). Never throws except for an abort. */
  /**
   * 0.1.9 (design 10, R15): the digest of the app's webprint* search macros (a stored slice was
   * made by the searches as they were). data/macros of the app (definitions and args), else the
   * conf-macros listing; one level of `macro` references inside a definition is expanded. null
   * when neither can be read (cache_off_macros: stored slices then only resume this build).
   */
  async macroDigest({ signal = null } = {}) {
    if (this.macros) return sha256Str(canonical(Object.keys(this.macros).sort().map((k) => [k, String(this.macros[k])])));
    if (this._macroDigest !== undefined) return this._macroDigest;
    const c = this.client;
    const url = `${c.base}/servicesNS/-/${encodeURIComponent(c.app)}/`;
    const params = { output_mode: "json", count: "0", search: "name=webprint*" };
    const rows = (j) => (Array.isArray(j?.entry) ? j.entry : []).map((e) => [String(e.name || ""), String(e.content?.definition ?? ""), String(e.content?.args ?? "")])
      .filter(([n]) => n.startsWith("webprint"));
    let got = null;
    for (const path of ["data/macros", "configs/conf-macros"]) {
      try { got = rows(await c.request(url + path, { params, signal })); break; } catch (e) { if (e?.name === "AbortError") throw e; }
    }
    if (got === null || !got.length) { this._macroDigest = null; return null; }
    const def = new Map(got.map(([n, d]) => [n.replace(/\(\d+\)$/, ""), d]));
    // R15: one level of the other macros a webprint definition names (a user's filter macro
    // changes the data as much as our own); each read by name, "?" when it cannot be read
    const REF = /`([A-Za-z0-9_]+)(\(([^`]*)\))?`/g;
    const want = new Set();
    for (const [, d] of got) for (const mm of d.matchAll(REF)) if (!def.has(mm[1])) want.add(mm[3] === undefined ? mm[1] : `${mm[1]}(${mm[3].split(",").length})`);
    for (const n of [...want].sort()) {
      let d = "?";
      try {
        const j = await c.request(url + `data/macros/${encodeURIComponent(n)}`, { params: { output_mode: "json" }, signal });
        const e = Array.isArray(j?.entry) ? j.entry[0] : null;
        if (e) d = String(e.content?.definition ?? "");
      } catch (e) { if (e?.name === "AbortError") throw e; }
      def.set(n.replace(/\(\d+\)$/, ""), d);
    }
    const expand = (d) => d.replace(REF, (m, n) => (def.has(n) ? `\u0060${n}=${def.get(n)}\u0060` : m));
    got.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    this._macroDigest = sha256Str(canonical(got.map(([n, d, a]) => [n, expand(d), a])));
    return this._macroDigest;
  }

  async readQuota({ signal = null, refresh = false } = {}) {
    if (this.quotaOpt && typeof this.quotaOpt === "object") return (this.quota = { ...this.quotaOpt });
    if (this.quotaOpt === false) return (this.quota = { source: "user_default", diskMB: JOBS.QUOTA_USER.disk_mb, jobs: JOBS.QUOTA_USER.jobs, cumJobs: null, srchMaxTime: null, running: 0, usedMB: 0, readAt: Date.now() });
    if (!refresh && this.quota && Date.now() - this.quota.readAt < this.quotaCacheMs) return this.quota;
    this.quota = await readQuota(this.client, { signal });
    return this.quota;
  }

  /** slice options of a plan from the quota: {sliceRows, concurrency, maxCount} (jobs only) */
  jobSizing(req, quota) {
    const base = this.planOpts.sliceRows ?? (req.purpose === "live" ? DEFAULTS.liveSliceRows : DEFAULTS.sliceRows);
    if (!this.irJobs) return { sliceRows: base, concurrency: 2, maxCount: null };
    return jobSizing(quota, { purpose: req.purpose, baseRows: base, bytesPerRow: this.bytesPerRow, diskBytesPerRow: this.diskBytesPerRow, rowsPerSec: this.rowsPerSec });
  }

  /** A new build: a fresh random sid nonce (never a hash of plan inputs, R19) and retry budget. */
  /** a slice completed: its progress refunds one retry of the build's budget (R18) */
  sliceDone() { this.client.refund?.(1); }

  beginBuild() {
    const b = new Uint8Array(4);
    (globalThis.crypto?.getRandomValues ? globalThis.crypto.getRandomValues(b) : b.forEach((_, i) => { b[i] = Math.floor(Math.random() * 256); }));
    this.nonce = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    this.seq = 0;
    this.client.resetBudget?.();
  }

  /** Delete every job of this source still alive (cancel, failure, watchdog stop). */
  async cleanup({ capMs = 10000 } = {}) {
    // only this build's jobs: the client is shared (a live run and a baseline, context jobs)
    if (!this.nonce) return 0;
    return this.client.cleanupJobs?.({ capMs, prefix: `webprint_ir_${this.nonce}_` }) ?? 0;
  }

  // export failed in a way jobs may not: switch for the rest of the session
  _fallback(e) {
    if (this.mode !== "export" || e?.name === "AbortError") return false;
    const blocked = e instanceof TypeError || (e instanceof SplunkError && [400, 403, 404, 405, 501, 502, 503, 504].includes(e.status))
      || e?.code === "export_incomplete";
    if (!blocked) return false;
    this.mode = "job";
    this.fallbackReason = String(e?.message || e);
    this.log(`export is not usable (${this.fallbackReason}); using search jobs`);
    this.onWarn?.(`Export is not usable here (${this.fallbackReason.slice(0, 60)}); using search jobs (slower)`);
    return true;
  }

  async census(earliest, latest, signal, target = null) {
    // hours start on the hour: widen to whole hours so the first and last are counted whole
    const a = Math.floor(earliest / 3600) * 3600, b = Math.ceil(latest / 3600) * 3600;
    return parseCensus(await this._small(censusSearch(this.macros, { target }), { earliest: a, latest: b, signal }));
  }

  async skew(earliest, latest, signal) {
    return parseSkew(await this._small(skewSearch(this.macros), { earliest, latest, signal }));
  }

  /**
   * Records per census event (the k probe): the newest KPROBE_EVENTS events of the window,
   * counted as events and as IR records. → {events, records, k}. plan() passes k to makePlan
   * as rowsPerEvent of that live or targeted plan, which multiplies it into every estimate (and
   * the plan key, so k = 1 keeps the ids); later plans (a baseline) do not inherit it.
   */
  async kProbe(earliest, latest, signal) {
    return parseKProbe(await this._small(kProbeSearch(this.macros), { earliest, latest, signal }));
  }

  /** whether plan() runs the k probe for `req` (0.1.8: baselines too; a k of 10 would
   * otherwise fetch ten times the planned rows) */
  static probes(req, probeK = true) { return !!probeK; }

  /** The searches plan() runs for `req` (the progress total) */
  static planSearches(req, { probeK = true } = {}) {
    const target = Array.isArray(req?.target) && req.target.length;
    const base = req?.purpose === "baseline";
    const extras = req?.extras !== false && (target || req?.purpose === "live" || base);
    // a baseline: k probe, kx probe, census, extras census, skew and the 900 s census (R8, run
    // only for a sampled plan; counted either way)
    return 2 + (SplunkSource.probes(req, probeK) ? 1 : 0) + (extras ? 1 : 0) + (base && extras && SplunkSource.probes(req, probeK) ? 1 : 0) + (base ? 1 : 0);
  }

  /** req: {purpose, earliest, latest, budgetRows?, extras, target?: CIDRs}; a target runs the
   * targeted census, so the slices of a targeted plan are few and large. A live plan carries the
   * live limit (limitRows, overLimit) and the extra-source census (extrasEvents, extrasEstRows). */
  async plan(req, { signal, onSearch = null } = {}) {
    const target = Array.isArray(req.target) && req.target.length ? req.target : null;
    if (target && req.purpose === "baseline") throw new Error("a baseline takes no target");
    // the quota first (REST, not a search): the slice size and the concurrency of the plan
    const quota = this.irJobs ? await this.readQuota({ signal, refresh: !!req.refreshQuota }) : null;
    // review F3: the disk-quota recovery's test at plan time (a quota too full for the smallest
    // slice fails here, before any search, not after most of the fetch)
    if (quota && !diskFitsMinSlice(quota, this.diskBytesPerRow)) throw new SplunkError(diskFullText(quota), { code: "disk_quota_full" });
    let kp = null, kxp = null;
    const base = req.purpose === "baseline";
    const probe = async (terms) => {
      try { return parseKProbe(await this._small(kProbeSearch(this.macros, terms ? { terms } : {}), { earliest: req.earliest, latest: req.latest, signal })); } catch (e) {
        if (e?.name === "AbortError") throw e;
        return { error: String(e?.message || e).slice(0, 120) };
      } finally { onSearch?.(); }
    };
    if (SplunkSource.probes(req, this.probeK)) {
      kp = await probe(null);
      // R2: the extras' own records per event, so a many-records web k never counts them
      if (base && req.extras) kxp = await probe(this.marks ? "extras_marks" : "extras");
    }
    const pad0 = this.padOverride ?? PAD_DEFAULT;
    // with the pad at the block edges the census covers the pad hours too (their slices are
    // sized from it); the blocks are still chosen inside [earliest, latest) only
    const census = await this.census(this.edgePad ? req.earliest - pad0 : req.earliest, this.edgePad ? req.latest + pad0 : req.latest, signal, target);
    onSearch?.();
    // The skew search samples 5 000 events; the docker run found its extremes (1 069 s) far
    // below the true spread of one Event Hub body (3 542 s), and a pad below the spread drops
    // rows at slice edges. So the pad is the clamp maximum unless the user sets one; the
    // measurement is shown (suggestedPad) and warns when even the maximum looks too small.
    const skew = await this.skew(req.earliest, req.latest, signal);
    onSearch?.();
    const pad = this.padOverride ?? PAD_DEFAULT;
    const k = kp && !kp.error && kp.events > 0 ? kp.k : this.rowsPerEvent;
    const kx = kxp && !kxp.error && kxp.events > 0 ? kxp.k : 1;
    const sizing = this.jobSizing(req, quota);
    // a baseline counts its extras too (the budget holds them, design 4.2): the extras census
    let xcensus = null;
    if (base && req.extras) {
      const a = Math.floor(req.earliest / 3600) * 3600, b = Math.ceil(req.latest / 3600) * 3600;
      xcensus = parseCensus(await this._small(extrasCensusSearch(this.macros, { marks: this.marks }), { earliest: a, latest: b, signal }));
      onSearch?.();
    }
    const now = base ? Math.floor(this.now() / 1000 / 3600) * 3600 : null;
    const ctx = { ...this.planOpts, census, pad, rowsPerEvent: k, source: "splunk",
      ...(this.irJobs ? { sliceRows: sizing.sliceRows, minSlice: this.minSlice } : {}), ...(this.edgePad ? { edgePad: true } : {}),
      ...(base ? { xcensus, extrasPerEvent: kx, windowPushdown: this.windowPushdown, now } : {}) };
    let plan = makePlan(req, ctx);
    // R8: a sampled plan with the window clause may use sub-hour tiles: their rows come from a
    // 900 s census (an hour's events may all fall in ten minutes), then the plan is made again
    let fine = null;
    if (base) {
      if (plan.sampled && (this.windowPushdown ?? BB.sliced.window_pushdown_baseline_default) !== "off") {
        const a = Math.floor(req.earliest / 3600) * 3600, b = Math.ceil(req.latest / 3600) * 3600;
        fine = parseFineCensus(await this._small(fineCensusSearch(this.macros), { earliest: a, latest: b, signal }));
        plan = makePlan(req, { ...ctx, fine });
      }
      onSearch?.();
    }
    plan.census = census;
    if (base) {
      // the inputs of a re-plan (the k check, R23): the census is reused while it is fresh
      plan.planInputs = { req: { ...req }, ctx: { ...ctx, fine }, at: this.now() };
      if (kxp) plan.kxProbe = kxp;
    }
    // additive: the job path of the plan (numbers and fixed words only; no role or user name)
    if (this.irJobs) {
      plan.quota = quotaFacts(quota, sizing);
      plan.concurrency = sizing.concurrency;
      plan.maxCount = sizing.maxCount;
    }
    if (kp) plan.kProbe = kp;
    // a targeted plan fetches every extra-source event of the window (T4): count them, so the
    // estimate does not look cheap on a tenant whose Graph or Key Vault logs are large. A full
    // live window counts them too (they are inside its census; shown apart in the estimate).
    if (req.extras && (target || req.purpose === "live") && !base) {
      const a = Math.floor(req.earliest / 3600) * 3600, b = Math.ceil(req.latest / 3600) * 3600;
      const xc = parseCensus(await this._small(extrasCensusSearch(this.macros, { marks: this.marks }), { earliest: a, latest: b, signal }));
      plan.extrasEvents = xc.reduce((n, [, c]) => n + c, 0);
      plan.extrasEstRows = Math.round(plan.extrasEvents * k);
      onSearch?.();
    }
    applyLimit(plan, this.planOpts);
    plan.skew = skew;
    plan.suggestedPad = padFromSkew(skew);
    const worst = Math.max(...[skew.p01, skew.p99, skew.max, skew.min].filter((x) => x !== null).map(Math.abs), 0);
    if (worst + 60 > pad) plan.padWarning = `records lie up to ${Math.ceil(worst)} s from their event's _time, beyond the pad of ${pad} s`;
    plan.mode = this.mode;
    return plan;
  }

  async open(slice, signal, { attempt = 0, plan = null } = {}) {
    const search = irSearch(slice.kind, this.macros, { target: slice.kind === "web" ? slice.target || null : null, cisa: this.cisa, marks: this.marks,
      window: slice.kind === "web" && slice.pushdown ? slice.window : null });
    const range = { earliest: slice.earliest, latest: slice.latest, signal };
    if (this.irJobs) return this._openJob(search, slice, range, attempt);
    if (this.mode === "export") {
      try {
        return await this.client.exportCsv(search, range);
      } catch (e) {
        if (!this._fallback(e)) throw e;
      }
    }
    // progress v2: the job's dispatch state and result pages (collect.js sets the hooks per run)
    return this.client.jobCsv(search, { ...range, onProgress: (j) => this.onJob?.(slice, j), onPage: (p) => this.onPage?.(slice, p) });
  }

  /** one IR slice as a normal job, paged as bytes (design 6.3-6.4); a disk-quota refusal waits
   * for our own jobs to be deleted, re-reads the quota and fails clearly when the disk is used
   * by other searches (R17) */
  async _openJob(search, slice, range, attempt) {
    if (!this.nonce) this.beginBuild();
    const seq = ++this.seq;
    const maxCount = this.plannedMaxCount ?? null;
    for (let tries = 0; ; tries++) {
      const sid = `webprint_ir_${this.nonce}_${seq}_${attempt}${tries ? `_${tries}` : ""}`;
      const st = this.client.jobStream(search, { ...range, sid, ttl: this.jobTtl, autoCancel: this.jobAutoCancel, maxCount,
        onProgress: (j) => this.onJob?.(slice, j), onPage: (p) => this.onPage?.(slice, p) });
      // the job is dispatched in the stream's start(): a refusal shows at the first read
      const reader = st.getReader();
      let first;
      try { first = await reader.read(); } catch (e) {
        if (e?.code !== "disk_quota" || tries >= 2) throw e;
        await this._diskWait(range.signal, e);
        continue;
      }
      let pending = first;
      return new ReadableStream({
        async pull(c) {
          const r = pending ?? await reader.read();
          pending = null;
          if (r.done) c.close(); else c.enqueue(r.value);
        },
        cancel(reason) { return reader.cancel(reason); },
      });
    }
  }

  async _diskWait(signal, err) {
    // our own jobs hold disk until DELETE: wait (at most 2 minutes) for the others to finish
    const t0 = Date.now();
    const ours = () => [...this.client.jobs].filter((s) => s.startsWith(`webprint_ir_${this.nonce}_`)).length;
    while (ours() > 0 && Date.now() - t0 < 120000) await sleep(500, signal);
    const q = await this.readQuota({ signal, refresh: true });
    if (!diskFitsMinSlice(q, this.diskBytesPerRow)) throw new SplunkError(diskFullText(q), { code: "disk_quota_full" });
  }

  /**
   * The k check's re-plan (design 5.3, R23): the same window and budget rules with the measured
   * records per event (web k', extras kx'), from the plan's cached census (no new searches)
   * while it is fresher than CENSUS_REUSE_S; else planned again from Splunk. → a new plan
   */
  async replan(plan, { k, kx = null, rowsMax = null, signal = null, onSearch = null } = {}) {
    const pi = plan?.planInputs;
    if (!pi) throw new Error("replan: the plan has no inputs");
    // 0.1.9 (design 5.4): the session re-plan lowers the Row budget maximum
    const req = Number(rowsMax) > 0 ? { ...pi.req, rowsMax: Math.floor(Number(rowsMax)) } : pi.req;
    if (this.now() - pi.at > BB.census_reuse_s * 1000) {
      this.rowsPerEvent = k;
      const p = await this.plan({ ...req }, { signal, onSearch });
      return p;
    }
    const ctx = { ...pi.ctx, rowsPerEvent: k, ...(kx ? { extrasPerEvent: kx } : {}) };
    const next = makePlan(req, ctx);
    for (const f of ["census", "quota", "concurrency", "maxCount", "kProbe", "kxProbe", "skew", "suggestedPad", "padWarning", "mode"]) if (plan[f] !== undefined) next[f] = plan[f];
    next.planInputs = { ...pi, req, ctx };
    next.replanned = { from: plan.rowsPerEvent, to: k, fromX: plan.extrasPerEvent ?? 1, toX: ctx.extrasPerEvent ?? 1 };
    return next;
  }

  onIncomplete(slice, attempt) {
    // export cut off twice: a proxy is probably closing long responses; jobs page instead
    if (this.mode === "export" && attempt >= 1) {
      this._fallback(Object.assign(new Error(`export of ${slice.id} ended early twice`), { code: "export_incomplete" }));
    }
  }

  onError(slice, err) {
    return this._fallback(err) || isTransient(err);
  }

  /** Re-estimate after the first slice (rows per census event, section 6.4); the bytes of a
   * row as Splunk sends it and the job's rate size the next plan's slices. */
  measured(rows, events, bytes = 0, seconds = 0) {
    if (events > 0) this.rowsPerEvent = kOf(rows, events);
    if (rows > 1000 && bytes > 0) {
      this.bytesPerRow = Math.round(bytes / rows);
      // the result file on the search head holds about what is sent (CSV; a little more for
      // the job's own fields): the disk estimate takes the larger of the two
      this.diskBytesPerRow = Math.max(this.bytesPerRow, JOBS.DISK_BYTES_PER_ROW_DEFAULT);
    }
    if (rows > 1000 && seconds > 0) this.rowsPerSec = rows / seconds;
    return this.rowsPerEvent;
  }
}
