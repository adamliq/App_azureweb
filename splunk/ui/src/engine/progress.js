// Live job details (progress v2, splunk/DESIGN.md 8.4): the stage catalog, the stage plan of a
// job, the ETA rules and the Tracker that turns engine calls into throttled snapshots.
//
// A side channel only: nothing here is read back by the engine, enters a report, a state, a
// canonical export or a digest; timestamps live only in the events. The Python twin is
// webprint/progress.py (same stage ids and labels, same ETA rules; test/progress.test.mjs and
// tests/test_progress.py check both against generated/vectors.json "progress").

/** [id, label] in pipeline order. webprint/progress.py STAGES holds the same pairs. */
export const STAGES = Object.freeze([
  ["queue", "Waiting for the previous job to stop"],
  ["read", "Reading files"],
  ["context", "Querying Splunk context"],
  ["plan", "Estimating the window"],
  ["fetch", "Fetching from Splunk"],
  ["ingest", "Parsing files"],
  ["parse", "Parsing fetched rows"],
  ["map", "Reading records"],
  ["join", "Joining sources"],
  ["extras", "Entra / Defender / Key Vault"],
  ["reduce", "Building sessions"],
  ["cross", "Merging partitions"],
  ["fingerprint", "Fingerprinting sessions"],
  ["embed", "Embedding vectors"],
  ["store", "Writing the vector index"],
  ["neighbours", "Scoring against the baseline"],
  ["clusters", "Clustering outliers"],
  ["patterns", "Matching patterns and campaigns"],
  ["classify", "Classifying sessions"],
  ["ips", "Building the Threat IPs table"],
  ["results", "Writing results"],
  ["analyst", "Analyst checks"],
  ["attach", "Attaching Splunk context"],
  ["tune", "Tuning thresholds"],
  ["save", "Saving to browser storage"],
  ["lock", "Waiting for another tab's save"],
  ["export", "Packing state"],
  ["import", "Unpacking state"],
  ["verify", "Checking against the Python reference"],
  ["restore", "Restoring your baseline"],
].map((x) => Object.freeze(x)));

const LABELS = new Map(STAGES);
/** The UI label of a stage id (the id itself for one outside the catalog). */
export const stageLabel = (id) => LABELS.get(id) || String(id || "");

export const MAX_STAGES = 32, MAX_WARN = 20, MAX_DETAIL = 80, MAX_WARN_TEXT = 160, MAX_BYTES = 2048;
const TERMINAL = new Set(["done", "failed", "cancelled"]);

/**
 * The stage plan of a job: {ids, skipped: {id: why}}. a: the RPC arguments; o: {patterns
 * (cfg.patterns), bare (the Splunk plan still has to be planned), context (live Splunk context),
 * append}. A stage that does not apply is listed as skipped with its reason; optional stages
 * (extras, queue, lock) are inserted by the Tracker when they happen.
 */
export function planStages(op, a = {}, o = {}) {
  const pats = o.patterns !== false;
  const front = () => {
    if (a.files) return ["ingest"];
    return [...(o.bare ? ["plan"] : []), "fetch", "parse"];
  };
  const plan = ["map", "join", "reduce", "cross"];
  if (op === "buildBaseline") {
    if (o.append) return { ids: [...front(), ...plan, "fingerprint", "embed", "store"], skipped: {} };
    return { ids: [...front(), ...plan, "fingerprint", "embed", "store", ...(pats ? ["patterns"] : [])], skipped: {} };
  }
  if (op === "detect") {
    const cold = a.baseline === false;
    const targeted = a.target !== null && a.target !== undefined;
    const ids = [...(o.context === "live" || o.context === true ? ["context"] : []), ...front(), ...plan, "fingerprint", "neighbours", "clusters",
      ...(pats ? ["patterns"] : []), "classify", "ips", "results", "analyst", ...(o.context ? ["attach"] : [])];
    const skipped = {};
    if (cold) { skipped.neighbours = "no baseline"; skipped.clusters = "no baseline"; }
    else if (targeted) skipped.clusters = "targeted";
    return { ids, skipped };
  }
  if (op === "planIr") return { ids: ["plan"], skipped: {} };
  if (op === "tune") return { ids: ["tune"], skipped: {} };
  if (op === "ctxFetch" || op === "ctxPostpass") return { ids: ["context"], skipped: {} };
  if (op === "importState") return { ids: ["import"], skipped: {} };
  if (op === "exportState") return { ids: ["export"], skipped: {} };
  return { ids: [], skipped: {} };
}

/**
 * The ETA rule (DESIGN.md 8.4, never invented): seconds left in the current stage, or null.
 * Only with a known total, at least 5 % done, at least 3 s into the stage and not yet done;
 * the slower of the smoothed and the stage-average rate; rounded up, to 5 s below a minute and
 * to whole minutes above. webprint/progress.py eta_secs is the same function.
 */
export function etaSecs(done, total, secs, ewma, avg) {
  if (total === null || total === undefined || !(total > 0) || done === null || done === undefined) return null;
  if (done >= total || done < 0.05 * total || secs < 3) return null;
  const rates = [ewma, avg].filter((r) => typeof r === "number" && r > 0 && Number.isFinite(r));
  if (!rates.length) return null;
  const raw = (total - done) / Math.min(...rates);
  if (!Number.isFinite(raw)) return null;
  return raw < 60 ? Math.max(5, Math.ceil(raw / 5) * 5) : Math.ceil(raw / 60) * 60;
}

const perfNow = () => (typeof performance !== "undefined" ? performance.now() : Date.now());
const r2 = (x) => Math.round(x * 100) / 100;
const clip = (s, n) => { const t = String(s ?? ""); return t.length > n ? `${t.slice(0, n - 1)}\u2026` : t; };
export const abortError = () => (typeof DOMException !== "undefined" ? new DOMException("cancelled", "AbortError")
  : Object.assign(new Error("cancelled"), { name: "AbortError" }));

/**
 * Tracker({emit, job, op, signal, params, now, every}): stage(), set(), add(), count(), put(),
 * warn(), compute(), tick() (a cancellation checkpoint that emits at most every `every` ms),
 * pulse() (the same without the checkpoint, for callbacks), end(), and step, the adapter for the
 * engine's older progress(stage | {stage, detail, done, total, unit, totalKind, inc, sub, warn})
 * calls. Stage start/end, warnings and the end are sent at once (merged within 50 ms).
 */
export class Tracker {
  constructor({ emit = null, job = null, op = "", signal = null, params = null, now = perfNow, every = 250, merge = 50 } = {}) {
    this.emitFn = emit;
    this.job = job;
    this.op = op;
    this.signal = signal;
    this.params = params;
    this.now = now;
    this.every = every;
    this.merge = merge;
    this.t0 = now();
    this.seq = 0;
    this.status = "running";
    this.stages = [];
    this.cur = null;
    this.counts = {};
    this.comp = null;
    this.warns = [];
    this.summary = null;
    this.last = -Infinity;
    this.timer = null;
    this.ended = false;
    this.step = (x) => this._step(x);
  }

  /** The planned stage list (ids in order) with the skipped ones and their reasons. */
  plan(ids, { skipped = {} } = {}) {
    this.stages = ids.slice(0, MAX_STAGES).map((id) => (skipped[id] ? { id, state: "skipped", why: skipped[id] } : { id, state: "pending" }));
    return this;
  }

  _secs() { return (this.now() - this.t0) / 1000; }

  _close(state = "done") {
    const c = this.cur;
    if (!c) return;
    const s = this.stages.find((x) => x.id === c.id && x.state === "current");
    if (s) {
      s.state = state;
      s.secs = r2(this._secs() - c.t0);
      if (typeof c.done === "number") s.n = c.done;
      if (c.unit) s.unit = c.unit;
      delete s.t0;
    }
    this.cur = null;
  }

  /** Start stage `id` (closing the current one) and send a snapshot now. */
  stage(id, { total, totalKind, unit, detail, done, sub } = {}) {
    if (this.ended) return this;
    this._close();
    const t = this._secs();
    let s = this.stages.find((x) => x.id === id && (x.state === "pending" || x.state === "skipped"));
    if (s && s.state === "skipped") s = null;          // a skipped stage that runs anyway is listed again
    if (!s) {
      // an optional stage: after the last stage that started
      let at = 0;
      this.stages.forEach((x, i) => { if (x.state === "done" || x.state === "current" || x.state === "failed") at = i + 1; });
      s = { id, state: "pending" };
      this.stages.splice(at, 0, s);
      if (this.stages.length > MAX_STAGES) this.stages.splice(MAX_STAGES);
    }
    s.state = "current";
    s.t0 = r2(t);
    delete s.why;
    this.cur = { id, t0: t, done: done ?? (total !== undefined && total !== null ? 0 : undefined), total: total ?? undefined,
      totalKind: total !== undefined && total !== null ? (totalKind || "exact") : undefined, unit, detail: detail ? clip(detail, MAX_DETAIL) : undefined,
      sub: sub || undefined, pts: [], ewma: null };
    this._force();
    return this;
  }

  /** Merge fields into the current stage (done, total, totalKind, unit, detail, sub); no emit. */
  set(f = {}) {
    const c = this.cur;
    if (!c) return this;
    if (f.total !== undefined && f.total !== null) { c.total = f.total; c.totalKind = f.totalKind || c.totalKind || "exact"; }
    if (f.totalKind && c.total !== undefined) c.totalKind = f.totalKind;
    if (f.done !== undefined && f.done !== null) c.done = f.done;
    if (f.unit) c.unit = f.unit;
    if (f.detail !== undefined) c.detail = f.detail ? clip(f.detail, MAX_DETAIL) : undefined;
    if (f.sub) c.sub = { ...(c.sub || {}), ...f.sub };
    return this;
  }

  /** cur.done += n; no emit. */
  add(n = 1) { if (this.cur) this.cur.done = (this.cur.done || 0) + n; return this; }
  /** counts[key] += n */
  count(key, n = 1) { this.counts[key] = (this.counts[key] || 0) + n; return this; }
  /** counts[key] = v */
  put(key, v) { if (v === null || v === undefined) delete this.counts[key]; else this.counts[key] = v; return this; }
  compute(c) { this.comp = c ? { ...(this.comp || {}), ...c } : null; return this; }

  /** A warning, deduplicated by code + key (a repeat counts n); sent at once. */
  warn(code, text, key = "") {
    if (this.ended) return this;
    const w = this.warns.find((x) => x.code === code && (x.key || "") === key);
    if (w) { w.n++; w.text = clip(text, MAX_WARN_TEXT); } else {
      this.warns.push({ code, text: clip(text, MAX_WARN_TEXT), n: 1, t: r2(this._secs()), ...(key ? { key } : {}) });
      if (this.warns.length > MAX_WARN) this.warns.splice(0, this.warns.length - MAX_WARN);
    }
    this._force();
    return this;
  }

  /** A checkpoint: AbortError once the signal is aborted; a snapshot when one is due. */
  tick() {
    if (this.signal?.aborted) throw abortError();
    return this.pulse();
  }

  /** A snapshot when one is due (at most one per `every` ms); never throws. */
  pulse() {
    if (!this.emitFn || this.ended) return this;
    if (this.now() - this.last >= this.every) this._emit();
    return this;
  }

  _force() {
    if (!this.emitFn) return;
    const since = this.now() - this.last;
    if (since >= this.merge) { this._emit(); return; }
    if (this.timer === null && typeof setTimeout === "function") {
      this.timer = setTimeout(() => { this.timer = null; if (!this.ended) this._emit(); }, Math.max(1, this.merge - since));
    }
  }

  _rate(c, t) {
    if (typeof c.done !== "number") return {};
    const pts = c.pts;
    const lp = pts[pts.length - 1];
    if (!lp || t - lp[0] >= 0.2) {
      if (lp) {
        const inst = (c.done - lp[1]) / (t - lp[0]);
        c.ewma = c.ewma === null ? inst : 0.3 * inst + 0.7 * c.ewma;
      }
      pts.push([t, c.done]);
      if (pts.length > 2) pts.splice(1, pts.length - 2);       // the first and the latest point
    }
    const span = pts.length >= 2 ? pts[pts.length - 1][0] - pts[0][0] : 0;
    const out = {};
    const secs = t - c.t0;
    const avg = secs > 0 ? c.done / secs : 0;
    if (pts.length >= 2 && span >= 1 && c.done > 0 && c.ewma !== null && c.ewma > 0) out.rate = Math.round(c.ewma * 10) / 10;
    const eta = out.rate ? etaSecs(c.done, c.total, secs, c.ewma, avg) : null;
    if (eta !== null) out.eta = eta;
    return out;
  }

  /** The snapshot of now (DESIGN.md 8.4.1), at most MAX_BYTES of JSON. */
  snapshot() {
    const t = this._secs();
    let cur = null;
    if (this.cur) {
      const c = this.cur;
      cur = { id: c.id };
      if (c.detail) cur.detail = c.detail;
      if (typeof c.done === "number") cur.done = c.done;
      if (c.total !== undefined) { cur.total = c.total; cur.totalKind = c.totalKind; }
      if (c.unit) cur.unit = c.unit;
      Object.assign(cur, this._rate(c, t));
      if (c.sub) cur.sub = c.sub;
    }
    const ev = { type: "progress", v: 2, job: this.job, op: this.op, seq: ++this.seq, t: r2(t), status: this.status,
      stages: this.stages.map((s) => ({ ...s })), cur, counts: { ...this.counts }, compute: this.comp, warn: this.warns.map((w) => ({ ...w })),
      summary: this.summary };
    if (this.seq === 1 || this.summary) ev.params = this.params;
    return fit(ev);
  }

  _emit() {
    if (!this.emitFn) return;
    if (this.timer !== null) { clearTimeout(this.timer); this.timer = null; }
    this.last = this.now();
    try { this.emitFn(this.snapshot()); } catch { /* a listener never stops the job */ }
  }

  /** The terminal snapshot: status done | failed | cancelled, with the summary. Idempotent. */
  end(status = "done", outcome = null, error = null) {
    if (this.ended) return this.summary;
    const failedStage = status === "done" ? null : this.cur?.id || null;
    this._close(status === "done" ? "done" : status === "cancelled" ? "cancelled" : "failed");
    if (status === "done") for (const s of this.stages) if (s.state === "pending") { s.state = "skipped"; s.why = "not needed"; }
    this.status = TERMINAL.has(status) ? status : "done";
    this.summary = { status: this.status, secs: r2(this._secs()), failedStage, error: error || null,
      stages: this.stages.filter((s) => s.state !== "pending" && s.state !== "skipped").map((s) => [s.id, s.secs ?? 0, s.n ?? null, s.unit ?? null]),
      counts: { ...this.counts }, warn: this.warns.map((w) => ({ code: w.code, text: w.text, n: w.n })), outcome: outcome || null };
    this._emit();
    this.ended = true;
    return this.summary;
  }

  _step(x) {
    if (x === null || x === undefined) return;
    if (typeof x === "string") {
      if (this.cur?.id !== x) this.stage(x);
      this.tick();
      return;
    }
    const { stage, inc, warn, count: cn, quiet, ...f } = x;
    if (f.rows !== undefined && f.done === undefined) f.done = f.rows;
    if (stage && stage !== this.cur?.id) this.stage(stage, f);
    else this.set(f);
    if (inc) this.add(inc);
    if (cn) for (const [k, v] of Object.entries(cn)) this.count(k, v);
    if (warn) this.warn(warn.code, warn.text, warn.key || "");
    if (quiet) this.pulse(); else this.tick();
  }
}

/** Keep a snapshot within MAX_BYTES: older warnings lose their text, then done stages their numbers. */
export function fit(ev) {
  let s = JSON.stringify(ev);
  if (s.length <= MAX_BYTES) return ev;
  if (ev.warn.length > 3) ev.warn = ev.warn.map((w, i) => (i < ev.warn.length - 3 ? { code: w.code, n: w.n } : w));
  s = JSON.stringify(ev);
  if (s.length <= MAX_BYTES) return ev;
  ev.stages = ev.stages.map((x) => (x.state === "done" ? { id: x.id, state: x.state } : x));
  s = JSON.stringify(ev);
  if (s.length <= MAX_BYTES) return ev;
  ev.warn = ev.warn.slice(-3).map((w) => ({ ...w, text: clip(w.text, 60) }));
  if (ev.cur?.detail) ev.cur.detail = clip(ev.cur.detail, 40);
  if (JSON.stringify(ev).length <= MAX_BYTES) return ev;
  ev.stages = ev.stages.map((x) => (x.state === "current" || x.state === "skipped" ? x : { id: x.id, state: x.state }));
  ev.warn = ev.warn.map((w) => ({ code: w.code, n: w.n }));
  return ev;
}

/** A tracker that does nothing (library use and tests pay nothing); step still checks no signal. */
export const NULL_TRACKER = Object.freeze({
  plan() { return this; }, stage() { return this; }, set() { return this; }, add() { return this; }, count() { return this; },
  put() { return this; }, compute() { return this; }, warn() { return this; }, tick() { return this; }, pulse() { return this; },
  end() { return null; }, snapshot() { return null; }, step: () => {},
});

/** A v1 event ({stage, done, total, unit, rate}) or a v2 snapshot as the page's current-stage view. */
export function curOf(ev) {
  if (!ev) return null;
  if (ev.v >= 2) return ev.cur;
  return { id: ev.stage || "", done: ev.done, total: ev.total, totalKind: ev.total ? "exact" : undefined, unit: ev.unit, rate: ev.rate };
}
