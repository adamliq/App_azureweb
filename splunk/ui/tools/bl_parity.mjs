// Exactness gate of the 0.1.8 job path (design 11.4 "Exact ... faults on"; not part of npm test):
// the same baseline window built three ways, then tuned and run on the same live file, and the
// canonical report sha of each compared:
//   jobs    the 0.1.8 job path (quota-sized jobs, edge pad) with faults: resets, 408s, idle
//           stalls, lost jobs, max_count truncation, a 429 storm
//   export  today's export path (padded slices, no faults)
//   file    the IR of [earliest - pad, latest + pad) as one file (the file path)
//
//   node --max-old-space-size=6144 tools/bl_parity.mjs [--events 800000] [--k 1] [--days 7]
//
// Prints one JSON line; exit 1 when the shas differ. The IR files live in a temporary
// directory that is removed at the end.
import { mkdtempSync, writeFileSync, readFileSync, rmSync, openSync, writeSync, closeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { startMock, IR_HEADER, END_ROW } from "../test/mock/mocksplunk.mjs";
import { EngineSession } from "../src/engine/index.js";
import { SplunkSource } from "../src/ingest/splunk.js";
import { SplunkClient } from "../src/ingest/rest.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opt = (name, d) => { const i = args.indexOf(`--${name}`); return i < 0 ? d : args[i + 1]; };
const events = Number(opt("events", 800000)), k = Number(opt("k", 1)), days = Number(opt("days", 7));
const CFG = JSON.parse(readFileSync(join(HERE, "..", "..", "..", "docs", "demo", "data", "config.json"), "utf8"));
const dir = mkdtempSync(join(tmpdir(), "wp-blparity-"));
const sha = (s) => createHash("sha256").update(s).digest("hex");
const PAD = 3600;

function writeIr(m, file, a, b, meta) {
  const fd = openSync(file, "w");
  writeSync(fd, `#wp ${JSON.stringify(meta)}\n${IR_HEADER}\n`);
  const { segs, rows } = m.week.segments(a, b);
  let buf = "";
  for (const r of m.week.rows(segs, 0, rows)) { buf += r.text + "\n"; if (buf.length > 1 << 20) { writeSync(fd, buf); buf = ""; } }
  writeSync(fd, buf + END_ROW + "\n");
  closeSync(fd);
}

const res = {};
try {
  const m0 = await startMock({ events, k, days });
  const t0 = m0.week.t0, t1 = t0 + days * 86400;
  writeIr(m0, join(dir, "baseline.wpir.csv"), t0 - PAD, t1 + PAD, { ir: 4, kind: "web", window: [t0, t1] });
  writeIr(m0, join(dir, "live.wpir.csv"), t1 - 7200, t1, { ir: 4, kind: "web", window: [t1 - 7200, t1] });
  await m0.close();
  const live = readFileSync(join(dir, "live.wpir.csv"));
  const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.length) }; };
  const runs = {
    jobs: { mock: { faults: { reset: 0.05, p408: 0.03, d408: 0.05, stall: 0.01, stallMs: 400, kill: 2, storm: [Date.now() + 3000, Date.now() + 6000] } }, src: { client: { idleMs: 300, pageSize: 5000 } }, maxCount: 60000 },
    export: { mock: {}, src: { irJobs: false, edgePad: false } },
    file: null,
  };
  for (const [name, r] of Object.entries(runs)) {
    const s = new EngineSession();
    s.setConfig({ config: CFG });
    const started = Date.now();
    let m = null, warns = {};
    if (r) {
      m = await startMock({ events, k, days, ...r.mock, ...(r.mock.faults?.storm ? { faults: { ...r.mock.faults, storm: [Date.now() + 3000, Date.now() + 6000] } } : {}) });
      const { client: co = {}, ...so } = r.src;
      const source = new SplunkSource({ client: new SplunkClient({ splunkdPath: "/x", fetchImpl: m.fetchImpl, backoffMs: 20, pollMs: 10, ...co }), ...so });
      let plan = await source.plan({ purpose: "baseline", earliest: t0, latest: t1, budgetRows: 1e12, extras: false });
      if (r.maxCount) plan = { ...plan, maxCount: r.maxCount };
      await s.buildBaseline({ plan, name: "p" }, { source, step: (e) => { if (e.warn) warns[e.warn.code] = (warns[e.warn.code] || 0) + 1; } });
    } else {
      await s.buildBaseline({ files: [file(join(dir, "baseline.wpir.csv"))], name: "p" });
    }
    await s.tune({ apply: true });
    const run = await s.detect({ files: [{ name: "live.wpir.csv", data: live.buffer.slice(live.byteOffset, live.byteOffset + live.length) }], detail: true });
    const text = s.exportRun({ runId: run.runId, format: "canonical" }).text;
    res[name] = { sha: sha(text), sessions: run.sessions, anomalies: run.anomalies, rowsFetched: s.lastFetch?.rows ?? null, s: Math.round((Date.now() - started) / 1000), warns,
      ...(m ? { mock: { jobs: m.stats.jobs, resets: m.stats.resetsInjected, stalls: m.stats.stallsInjected, killed: m.stats.killed || 0, truncated: m.stats.truncated,
        page408: m.stats.page408, refused408: m.stats.refused408, refused429: m.stats.refused429, resentRows: m.stats.dupRows, left: m.leftJobs().length } } : {}) };
    if (m) await m.close();
  }
} finally { rmSync(dir, { recursive: true, force: true }); }
const equal = res.jobs?.sha === res.export?.sha && res.export?.sha === res.file?.sha;
console.log(JSON.stringify({ events, k, days, equal, ...res }));
process.exit(equal ? 0 : 1);
