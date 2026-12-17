// The worker shell, as the build writes it to appserver/static/pages/engine.worker.mjs.
import { start } from "./engine.host.mjs";
start(self);
