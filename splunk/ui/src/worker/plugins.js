// Engine modules that register pool tasks (registerTasks) and host methods (registerMethods)
// when imported. Builder B's engine/index.js is added here when it lands, so the runtime has
// no static dependency on files that do not exist yet.
import "../compute/selftest.js";
import "../compute/benchsuite.js";
import "../engine/index.js";
