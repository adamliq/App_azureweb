// SplunkSource (splunk/DESIGN.md sections 6 and 7.1): census → skew → slices, each slice's IR
// streamed from search/v2/jobs/export, or from a search job when export does not work here.
import { SplunkClient, SplunkError, isTransient } from "./rest.js";
import { irSearch, censusSearch, extrasCensusSearch, skewSearch, parseCensus, parseSkew, padFromSkew, PAD_DEFAULT } from "./spl.js";
import { makePlan, DEFAULTS } from "./plan.js";
import { readAll } from "./gunzip.js";

const dec = new TextDecoder();

export class SplunkSource {
  /**
   * @param {object} o
   *   client: a SplunkClient (or {splunkdPath, csrf, app, user, fetchImpl} to make one)
   *   macros: generated macro definitions to inline (docker tests; the app uses its macros.conf)
   *   mode: "export" (default; falls back to jobs) | "job"
   *   padOverride: seconds, replacing the default pad (3600)
   *   cisa: false runs the `_nocisa` IR searches (app setting cisa = off, design 11.4)
   *   plan options: sliceRows, blockHours, idleGap, seed
   */
  constructor(o = {}) {
    this.kind = "splunk";
    this.client = o.client instanceof SplunkClient ? o.client : new SplunkClient(o.client || {});
    this.macros = o.macros || null;
    this.mode = o.mode || "export";
    this.padOverride = o.padOverride ?? null;
    this.cisa = o.cisa !== false;
    this.planOpts = { sliceRows: o.sliceRows ?? DEFAULTS.sliceRows, blockHours: o.blockHours ?? DEFAULTS.blockHours,
                      idleGap: o.idleGap ?? DEFAULTS.idleGap, seed: o.seed ?? DEFAULTS.seed };
    this.rowsPerEvent = 1;
    this.log = o.log || (() => {});
    this.fallbackReason = null;
  }

  /** Text of a small search (census, skew), through export or a job like the slices. */
  async _small(search, { earliest, latest, signal } = {}) {
    if (this.mode === "export") {
      try {
        return dec.decode(await readAll(await this.client.exportCsv(search, { earliest, latest, signal })));
      } catch (e) {
        if (!this._fallback(e)) throw e;
      }
    }
    return dec.decode(await readAll(this.client.jobCsv(search, { earliest, latest, signal })));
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

  /** req: {purpose, earliest, latest, budgetRows?, extras, target?: CIDRs}; a target runs the
   * targeted census, so the slices of a targeted plan are few and large. */
  async plan(req, { signal, onSearch = null } = {}) {
    const target = Array.isArray(req.target) && req.target.length ? req.target : null;
    if (target && req.purpose === "baseline") throw new Error("a baseline takes no target");
    const census = await this.census(req.earliest, req.latest, signal, target);
    onSearch?.();
    // The skew search samples 5 000 events; the docker run found its extremes (1 069 s) far
    // below the true spread of one Event Hub body (3 542 s), and a pad below the spread drops
    // rows at slice edges. So the pad is the clamp maximum unless the user sets one; the
    // measurement is shown (suggestedPad) and warns when even the maximum looks too small.
    const skew = await this.skew(req.earliest, req.latest, signal);
    onSearch?.();
    const pad = this.padOverride ?? PAD_DEFAULT;
    const plan = makePlan(req, { ...this.planOpts, census, pad, rowsPerEvent: this.rowsPerEvent, source: "splunk" });
    plan.census = census;
    // a targeted plan fetches every extra-source event of the window (T4): count them, so the
    // estimate does not look cheap on a tenant whose Graph or Key Vault logs are large
    if (target && req.extras) {
      const a = Math.floor(req.earliest / 3600) * 3600, b = Math.ceil(req.latest / 3600) * 3600;
      const xc = parseCensus(await this._small(extrasCensusSearch(this.macros), { earliest: a, latest: b, signal }));
      plan.extrasEvents = xc.reduce((n, [, c]) => n + c, 0);
      onSearch?.();
    }
    plan.skew = skew;
    plan.suggestedPad = padFromSkew(skew);
    const worst = Math.max(...[skew.p01, skew.p99, skew.max, skew.min].filter((x) => x !== null).map(Math.abs), 0);
    if (worst + 60 > pad) plan.padWarning = `records lie up to ${Math.ceil(worst)} s from their event's _time, beyond the pad of ${pad} s`;
    plan.mode = this.mode;
    return plan;
  }

  async open(slice, signal, { attempt = 0 } = {}) {
    const search = irSearch(slice.kind, this.macros, { target: slice.kind === "web" ? slice.target || null : null, cisa: this.cisa });
    const range = { earliest: slice.earliest, latest: slice.latest, signal };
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

  onIncomplete(slice, attempt) {
    // export cut off twice: a proxy is probably closing long responses; jobs page instead
    if (this.mode === "export" && attempt >= 1) {
      this._fallback(Object.assign(new Error(`export of ${slice.id} ended early twice`), { code: "export_incomplete" }));
    }
  }

  onError(slice, err) {
    return this._fallback(err) || isTransient(err);
  }

  /** Re-estimate after the first slice (rows per census event, section 6.4). */
  measured(rows, events) {
    if (events > 0) this.rowsPerEvent = Math.max(0.01, rows / events);
    return this.rowsPerEvent;
  }
}
