// webprint worker shell: one module for the engine, pool and render workers (role by name).
import { start } from "./engine.host.mjs";
start(self);
