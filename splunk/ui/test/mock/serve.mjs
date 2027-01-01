// The mock splunkd in its own process (tools/bl_scale.mjs): argv[2] is the JSON of startMock's
// options; prints {"url": ...} on stdout when it listens, then serves until killed.
import { startMock } from "./mocksplunk.mjs";
const o = JSON.parse(process.argv[2] || "{}");
if (o.stormFromMs) o.faults = { ...(o.faults || {}), storm: [Date.now() + o.stormFromMs, Date.now() + o.stormFromMs + (o.stormMs || 60000)] };
const m = await startMock(o);
process.stdout.write(JSON.stringify({ url: m.url, totalRows: m.week.totalRows, t0: m.week.t0 }) + "\n");
process.on("SIGTERM", async () => { await m.close(); process.exit(0); });
