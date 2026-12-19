import { test } from "node:test";
import assert from "node:assert/strict";
import { nextVersion, setConf } from "../tools/bump_version.mjs";
import { checkVersions } from "../package.mjs";

test("nextVersion: patch, minor, major, explicit and refusals", () => {
  assert.deepEqual(nextVersion("0.1.0"), { version: "0.1.1", build: 101 });
  assert.deepEqual(nextVersion("0.1.9", "minor"), { version: "0.2.0", build: 200 });
  assert.deepEqual(nextVersion("0.2.3", "major"), { version: "1.0.0", build: 10000 });
  assert.deepEqual(nextVersion("0.1.1", "0.3.0"), { version: "0.3.0", build: 300 });
  assert.throws(() => nextVersion("0.1.1", "0.1.1"));
  assert.throws(() => nextVersion("0.1.1", "0.1.0"));
  assert.throws(() => nextVersion("0.1.99"));
  assert.throws(() => nextVersion("0.1", "patch"));
  assert.throws(() => nextVersion("0.1.0", "1.0"));
});

test("setConf writes [id], [launcher] and [install] together and passes checkVersions", () => {
  const conf = "[install]\n# c\nbuild = 100\n\n[launcher]\nversion = 0.1.0\n\n[package]\nid = webprint\n\n[id]\nname = webprint\nversion = 0.1.0\n";
  const out = setConf(conf, "0.1.1", 101);
  assert.match(out, /\[install\]\n# c\nbuild = 101\n/);
  assert.equal(out.match(/version = 0\.1\.1/g).length, 2);
  assert.ok(!out.includes("0.1.0"));
  assert.deepEqual(checkVersions(out, "0.1.1").errors, []);
});
