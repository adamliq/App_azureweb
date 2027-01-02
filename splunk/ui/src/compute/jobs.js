// Jobs, checkpoints and sleeping tabs (DESIGN.md 11.5). A job is a list of named steps; after
// each completed step job.json records it and its (small) output, written atomically (tmp +
// rename). Steps are idempotent from their inputs, so a job resumed after a reload, a crash or a
// discarded tab restarts at its first unfinished step and ends with the same result.

import { gate, AbortedError } from "./sched.js";
import { scrubText } from "../ingest/scrub.js";

const te = new TextEncoder(), td = new TextDecoder();
let seq = 0;

export class Job {
  constructor(store, data) { this.store = store; Object.assign(this, data); }

  get dir() { return `${this.store.root}/${this.id}`; }

  toJSON() {
    const { store, ...rest } = this;
    return rest;
  }

  async save() {
    this.updated = Date.now();
    const p = `${this.dir}/job.json`;
    await this.store.fs.write(`${p}.tmp`, te.encode(JSON.stringify(this)));
    await this.store.fs.rename(`${p}.tmp`, p);
  }

  outOf(name) { return this.steps.find((s) => s.name === name)?.out ?? null; }
  get next() { return this.steps.find((s) => !s.done) || null; }

  /** Run the remaining steps: impl[name](ctx) → output (JSON-able). Freeze waits between and
   * inside steps (ctx.yield); abort marks the job cancelled. */
  async run(impl, { signal = null, onStep = null } = {}) {
    this.status = "running";
    await this.save();
    try {
      for (const st of this.steps) {
        if (st.done) continue;
        await gate.wait();
        if (signal?.aborted) throw new AbortedError();
        const f = impl[st.name] || impl[st.name.split(":")[0]];
        if (!f) throw new Error(`job ${this.kind}: no implementation for step ${st.name}`);
        const t0 = Date.now();
        onStep?.(st.name, "start");
        const out = await f({ job: this, step: st.name, args: this.args, signal, outOf: (n) => this.outOf(n), dir: this.dir, fs: this.store.fs });
        st.out = out === undefined ? null : out;
        st.done = true;
        st.ms = Date.now() - t0;
        await this.save();
        onStep?.(st.name, "done");
      }
      this.status = "done";
    } catch (e) {
      this.status = e?.name === "AbortError" ? "cancelled" : "failed";
      // the message may carry Splunk's text (0.1.9 design 9): scrubbed as every shown text is
      this.error = { name: e?.name || "Error", message: scrubText(e?.message || String(e)) };
      await this.save().catch(() => {});
      throw e;
    }
    await this.save();
    return this.result();
  }

  result() { return this.steps.length ? this.steps[this.steps.length - 1].out : null; }
}

export class Jobs {
  constructor(fs, { root = "jobs" } = {}) { this.fs = fs; this.root = root; }

  async create(kind, args, steps, extra = {}) {
    const id = `${kind}-${Date.now().toString(36)}-${(++seq).toString(36)}`;
    const job = new Job(this, { id, kind, args, steps: steps.map((name) => ({ name, done: false, out: null })),
      status: "new", created: Date.now(), updated: Date.now(), ...extra });
    await job.save();
    return job;
  }

  async load(id) {
    const b = await this.fs.read(`${this.root}/${id}/job.json`);
    if (!b) return null;
    return new Job(this, JSON.parse(td.decode(b)));
  }

  async list() {
    const ids = new Set();
    for (const p of await this.fs.list(this.root)) {
      const parts = p.slice(this.root.length + 1).split("/");
      if (parts[1] === "job.json") ids.add(parts[0]);
    }
    const out = [];
    for (const id of [...ids].sort()) { const j = await this.load(id); if (j) out.push(j); }
    return out;
  }

  /** Jobs to offer for Resume: not done and not discarded. */
  async unfinished() { return (await this.list()).filter((j) => j.status !== "done" && j.status !== "cancelled"); }

  async discard(id) { await this.fs.remove(`${this.root}/${id}`); }
}
