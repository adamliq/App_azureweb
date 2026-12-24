#!/usr/bin/env node
// The JS side of the sampled-live parity test (splunk/PERFORMANCE.md "Memory guard", step 10):
// the browser engine analyses a live window through a fake Splunk source, sampled within a row
// budget (allow "sample"), exactly as an Analyse in Splunk Web does: the census, the plan
// (planBlocks, slices padded on _time), every slice fetched by _time and its rows kept by their
// own record time (the slice's window). The rows' _time is their record time moved by up to
// --skew seconds (an Event Hub body's spread), so the pad matters.
//
//   node tools/sampled_dump.mjs --dir DATA --out OUT --budget N [--block-hours H] [--pad S]
//        [--skew S] [--config FILE]
//
// DATA holds a demo manifest.json. OUT receives:
//   report.json   the canonical report (with report.sampling)
//   plan.json     {blocks, budgetRows, slices: [{id, kind, window, earliest, latest, rows}], files}
//   records.json  the canonical records the engine read (ir.read_ir of the slices, slices=True)
//   slices/       every slice as `python -m webprint.ir fetch` writes it (#wp meta + the text)
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.join(here, "..", "src");
const imp = (m) => import(path.join(SRC, m));

function args(argv) {
  const o = { blockHours: 2, pad: 3600, skew: 900, budget: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], val = () => argv[++i];
    if (a === "--dir") o.dir = val();
    else if (a === "--out") o.out = val();
    else if (a === "--config") o.config = val();
    else if (a === "--budget") o.budget = Number(val());
    else if (a === "--block-hours") o.blockHours = Number(val());
    else if (a === "--pad") o.pad = Number(val());
    else if (a === "--skew") o.skew = Number(val());
    else throw new Error(`unknown argument ${a}`);
  }
  if (!o.dir || !o.out || !(o.budget > 0)) throw new Error("usage: sampled_dump.mjs --dir DATA --out OUT --budget N [options]");
  return o;
}

const readText = (p) => {
  const b = fs.readFileSync(p);
  return (b[0] === 0x1f && b[1] === 0x8b ? zlib.gunzipSync(b) : b).toString("utf8");
};

async function main() {
  const o = args(process.argv.slice(2));
  const { EngineSession } = await imp("engine/index.js");
  const { canonical } = await imp("engine/pyjson.js");
  const { IrReader, rowTime, formatRow, HEADER, SENTINEL, IR_VERSION, readIr } = await imp("engine/ir.js");
  const { makePlan, applyLimit, HOUR } = await imp("ingest/plan.js");
  const { bytesStream } = await imp("ingest/source.js");
  const man = JSON.parse(fs.readFileSync(path.join(o.dir, "manifest.json"), "utf8"));
  const cfg = JSON.parse(fs.readFileSync(o.config || path.join(o.dir, man.config), "utf8"));
  const file = (n) => ({ name: n, data: new Uint8Array(fs.readFileSync(path.join(o.dir, n))) });

  // the live IR: rows with their record time and text, by kind (the demo: one web, one extras file)
  const kinds = { web: [], extras: [] };
  let tag = "";
  for (const n of man.live) {
    const kind = /extras/.test(n) ? "extras" : "web";
    const r = new IrReader((row) => kinds[kind].push({ t: rowTime(row), text: formatRow(row) }));
    r.push(readText(path.join(o.dir, n)));
    r.end();
    tag = r.endTag || tag;
  }
  // _time: the record time moved by a deterministic skew within ±skew (rows without a time: the window start)
  const times = kinds.web.map((x) => x.t).filter((t) => t !== null);
  const earliest = Math.floor(Math.min(...times) / HOUR) * HOUR, latest = Math.ceil((Math.max(...times) + 1) / HOUR) * HOUR;
  for (const k of Object.keys(kinds)) kinds[k].forEach((x, i) => { x.tt = x.t === null ? earliest : x.t + (((i * 2654435761) >>> 0) % (2 * o.skew + 1)) - o.skew; });
  // the census: events per hour of _time (one record per event here, k = 1)
  const hours = new Map();
  for (const x of kinds.web) { const h = Math.floor(x.tt / HOUR) * HOUR; hours.set(h, (hours.get(h) || 0) + 1); }
  const census = [...hours.entries()].sort((a, b) => a[0] - b[0]);
  const plan = applyLimit(makePlan({ purpose: "live", earliest, latest, budgetRows: o.budget, extras: true },
    { census, pad: o.pad, blockHours: o.blockHours, rowsPerEvent: 1, source: "splunk" }));
  if (!plan.sampled) throw new Error(`the budget ${o.budget} does not sample this window (${plan.estRows} rows)`);

  fs.mkdirSync(path.join(o.out, "slices"), { recursive: true });
  const served = [];
  const enc = new TextEncoder();
  const head = HEADER.join(",");
  const end = SENTINEL + ",".repeat(HEADER.length - 1) + tag;
  const source = {
    kind: "fake-splunk",
    async open(slice) {
      const rows = kinds[slice.kind].filter((x) => x.tt >= slice.earliest && x.tt < slice.latest);
      const body = [head, ...rows.map((x) => x.text), end].join("\n") + "\n";
      const meta = { ir: IR_VERSION, kind: slice.kind, window: slice.window };
      const name = `${slice.id}.wpir.csv`;
      fs.writeFileSync(path.join(o.out, "slices", name), "#wp " + JSON.stringify(meta) + "\n" + body);
      served.push({ id: slice.id, kind: slice.kind, window: slice.window, earliest: slice.earliest, latest: slice.latest, rows: rows.length, file: name, body });
      return bytesStream(enc.encode(body), 1 << 16);
    },
  };

  const s = new EngineSession();
  s.setConfig({ config: cfg });
  await s.buildBaseline({ files: man.baseline.map(file), name: "baseline" });
  await s.tune({ apply: true });
  // a sampled plan without allow "sample" is refused (nothing is sampled silently)
  let refused = false;
  try { await s.detect({ plan, learn: false, detail: true }, { source }); } catch (e) { refused = /allow "sample"/.test(e.message); }
  if (!refused) throw new Error("a sampled plan ran without allow \"sample\"");
  served.length = 0;
  const r = await s.detect({ plan, learn: false, detail: true, allow: "sample" }, { source });
  const rep = s.model(r.runId).r;
  fs.writeFileSync(path.join(o.out, "report.json"), s.exportRun({ runId: r.runId, format: "canonical" }).text);
  // the plan's order (the engine reads the slices in it)
  const order = new Map(plan.slices.map((x, i) => [x.id, i]));
  served.sort((a, b) => order.get(a.id) - order.get(b.id));
  const texts = served.map((x) => `#wp ${JSON.stringify({ ir: IR_VERSION, kind: x.kind, window: x.window })}\n${x.body}`);
  fs.writeFileSync(path.join(o.out, "records.json"), canonical(readIr(texts, { slices: true })));
  fs.writeFileSync(path.join(o.out, "plan.json"), JSON.stringify({ blocks: plan.blocks, budgetRows: plan.budgetRows, window: plan.window,
    estRows: plan.estRows, slices: served.map(({ body, ...x }) => x), files: served.map((x) => x.file), sampling: rep.sampling ?? null }, null, 1));
  process.stdout.write(JSON.stringify({ sessions: r.sessions, anomalies: r.anomalies, blocks: plan.blocks.length, slices: served.length }) + "\n");
}

main().catch((e) => { process.stderr.write(String(e?.stack || e) + "\n"); process.exit(1); });
