// worker_threads adapter: runs src/worker/entry.js in a Node worker as if it were a browser
// worker named workerData.name (pool workers for the node tests; no OPFS, so runs are inline).
import { parentPort, workerData } from "node:worker_threads";
import { start } from "../src/worker/entry.js";

const scope = {
  name: workerData.name,
  postMessage: (m, t) => parentPort.postMessage(m, t),
  set onmessage(f) { parentPort.removeAllListeners("message"); parentPort.on("message", (d) => f({ data: d })); },
};
await start(scope);
