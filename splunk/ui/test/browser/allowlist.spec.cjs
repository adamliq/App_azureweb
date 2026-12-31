// The IP allow-list in Chromium (DESIGN.md 29, splunk/DESIGN.md 27) on the demo page:
// 1. Threat IPs "Allow-list this IP" on the synthetic scanner: the confirm dialog, the row hides,
//    the tiles drop, the toggle shows it greyed, Investigate shows the banner.
// 2. The ARTEX address (CISA hits): the dialog says it will be a conflict; it stays visible and
//    the conflict banner shows on Threat IPs and Overview.
// 3. Removing the entries restores the counts and the canonical report of the run.
// 4. Settings import of CSV, text and JSON: errors per line with Apply disabled, Merge and
//    Replace diff counts; export of each format equals the Python CLI's bytes (formula escaped).
// 5. A whitelist.csv dropped on Data opens the import preview (it is not IR).
// 6. The list survives a reload (engine storage); localStorage and sessionStorage hold no
//    allow-listed address and no engine event carries one.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const { execFileSync } = require("node:child_process");
const { pw, launch, serve, parityRe } = require("./_pw.cjs");

const UI = path.join(__dirname, "..", "..");
const ROOT = path.join(UI, "..", "..");
const DEMO_DATA = path.join(ROOT, "docs", "demo", "data");
const OUT = path.join(__dirname, "out");
const skip = (!pw && "playwright unavailable") || (!fs.existsSync(DEMO_DATA) && "no demo data");
const SCANNER = "198.51.100.23", ARTEX = "203.0.113.150";

async function openUi(browser, srv, ctx = null) {
  const c = ctx || await browser.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true });
  if (!ctx) {
    // every engine event the page receives (to check that none carries an address)
    await c.addInitScript(() => {
      window.__evs = [];
      const W = window.Worker;
      window.Worker = class extends W {
        constructor(...a) {
          super(...a);
          this.addEventListener("message", (e) => { try { if (e.data && e.data.type === "event") window.__evs.push(JSON.stringify(e.data.ev)); } catch { /* not JSON */ } });
        }
      };
    });
  }
  const page = await c.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  await page.goto(`${srv.url}/test/browser/dist/index.html`);
  await page.waitForFunction(() => window.__webprintReady || window.__webprintError, null, { timeout: 180000 });
  assert.equal(await page.evaluate(() => window.__webprintError || null), null);
  await page.waitForSelector('[data-testid="parity"]', { timeout: 300000 });
  assert.match(await page.textContent('[data-testid="parity"]'), parityRe(/identical/));
  return { ctx: c, page, errors };
}

const rowCount = (page) => page.evaluate(() => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount") || 0) - 1);
const rowOf = (page, ip) => page.evaluate((a) => {
  const r = [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')].find((x) => x.querySelectorAll("[role=cell]")[1]?.textContent.trim() === a);
  return r ? { cls: r.className, text: r.textContent } : null;
}, ip);
const summary = (page) => page.evaluate(() => window.__webprint.api.q("ipsSummary").then((s) => ({ lm: s.totals.likely_malicious, al: s.totals.allowlisted ?? null })));
const canonSha = (page) => page.evaluate(() => window.__webprint.api.call("exportRun", { format: "canonical", as: "sha256" }).then((x) => x.sha256));

async function filterIps(page, ip) {
  await page.click("#tab-ips");
  await page.waitForSelector('[data-testid="ips-filter"]', { timeout: 60000 });
  await page.fill('[data-testid="ips-filter"]', ip);
}

async function allowFromThreatIps(page, ip, reason, { conflict = false } = {}) {
  await filterIps(page, ip);
  const btn = `[data-testid="al-add"][aria-label="Allow-list this IP ${ip}"]`;
  await page.waitForSelector(btn, { timeout: 60000 });
  await page.click(btn);
  await page.waitForSelector('[data-testid="al-ip-dialog"]');
  assert.equal(await page.inputValue('[data-testid="al-ip-input"]'), ip, "the exact address is the default");
  await page.waitForSelector('[data-testid="al-preview"]', { timeout: 30000 });
  if (conflict) assert.match(await page.textContent('[data-testid="al-dialog-conflict"]'), /will be shown as a conflict, not hidden/);
  else assert.equal(await page.$('[data-testid="al-dialog-conflict"]'), null);
  assert.ok(await page.isDisabled('[data-testid="al-confirm"]'), "a reason is required");
  await page.fill('[data-testid="al-reason"]', reason);
  await page.click('[data-testid="al-confirm"]');
  await page.waitForSelector('[data-testid="al-ip-dialog"]', { state: "detached", timeout: 60000 });
}

test("Threat IPs: allow-list the scanner (hidden, tiles drop, toggle), the ARTEX conflict, Investigate banner, remove restores the run", { skip, timeout: 900000 }, async () => {
  execFileSync(process.execPath, [path.join(UI, "build.mjs"), "--harness"], { cwd: UI, stdio: "pipe" });
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  try {
    const { page, errors } = await openUi(browser, srv);
    const sha0 = await canonSha(page);
    const s0 = await summary(page);
    assert.equal(s0.al, null, "no list: no allowlisted total");
    await filterIps(page, SCANNER);
    await page.waitForFunction((a) => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')].some((r) => r.textContent.includes(a)), SCANNER, { timeout: 60000 });
    const n0 = await rowCount(page);
    const tiles0 = await page.textContent('[data-testid="ips-tiles"]');
    // 1. the scanner: hidden, the tiles drop, the toggle shows it greyed at the end
    await allowFromThreatIps(page, SCANNER, "Synthetic scanner CHG-1234");
    await page.waitForFunction((n) => Number(document.querySelector('.wp-vt[aria-label="Top IPs"]')?.getAttribute("aria-rowcount") || 0) - 1 === n - 1, n0, { timeout: 60000 });
    assert.equal(await rowOf(page, SCANNER), null, "the suppressed row is hidden");
    const s1 = await summary(page);
    assert.equal(s1.lm, s0.lm - 1, "the likely-malicious total drops");
    assert.equal(s1.al, 1);
    assert.notEqual(await page.textContent('[data-testid="ips-tiles"]'), tiles0);
    assert.match(await page.textContent('[data-testid="al-note"]'), /1 allow-listed addresses not counted/);
    const tg = '[data-testid="al-toggle"]';
    assert.equal(await page.getAttribute(tg, "aria-pressed"), "false");
    assert.match(await page.getAttribute(tg, "aria-label"), /Show allow-listed \(1\)/);
    await page.click(tg);
    await page.waitForFunction((a) => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')].some((r) => r.textContent.includes(a) && r.classList.contains("wp-al-dim")), SCANNER, { timeout: 60000 });
    assert.match((await rowOf(page, SCANNER)).text, /Allow-listed/);
    await page.click(tg);
    // Investigate: the banner names the entry
    await page.click("#tab-investigate");
    await page.waitForSelector('[data-testid="inv-search"]');
    await page.fill('[data-testid="inv-search"]', SCANNER);
    await page.press('[data-testid="inv-search"]', "Enter");
    await page.waitForSelector('[data-testid="inv-al"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="inv-al"]'), /Allow-listed by 198\.51\.100\.23: Synthetic scanner CHG-1234/);
    assert.ok(await page.$('[data-testid="inv-al"] [data-testid="al-remove"]'), "Investigate offers Remove");

    // 2. the ARTEX address: a conflict, never hidden
    await allowFromThreatIps(page, ARTEX, "ARTEX test range", { conflict: true });
    await page.waitForSelector('[data-testid="al-conflict-banner"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="al-conflict-banner"]'), /203\.0\.113\.150 \(CISA indicator/);
    await page.waitForFunction((a) => [...document.querySelectorAll('.wp-vt[aria-label="Top IPs"] .wp-vt-row')].some((r) => r.textContent.includes(a) && /conflict/.test(r.textContent) && !r.classList.contains("wp-al-dim")), ARTEX, { timeout: 60000 });
    const s2 = await summary(page);
    assert.equal(s2.lm, s1.lm, "a conflict still counts");
    await page.click("#tab-overview");
    await page.waitForSelector('[data-testid="al-conflict-banner"]', { timeout: 60000 });
    assert.match(await page.textContent('[data-testid="tiles"]'), /allow-listed hidden/);

    // 3. remove both from Settings: the counts and the canonical report are the original ones
    await page.click("#tab-settings");
    await page.waitForSelector('[data-testid="al-table"]');
    for (let i = 0; i < 2; i++) {
      await page.click('[data-testid="al-row-remove"]');
      await page.click('[data-testid="al-remove-confirm"]');
      await page.waitForSelector('[data-testid="al-remove-dialog"]', { state: "detached" });
    }
    await page.waitForSelector('[data-testid="al-empty"]', { timeout: 60000 });
    assert.deepEqual(await summary(page), s0);
    assert.equal(await canonSha(page), sha0, "the run's canonical report is the one never allow-listed");
    assert.deepEqual(errors, []);
  } finally { await browser.close(); await srv.close(); }
});

test("Settings import (errors, Merge, Replace), export bytes equal the Python CLI, Data drop, survives a reload, no address in storage or events", { skip, timeout: 900000 }, async () => {
  const srv = await serve({ extraRoots: { "/demo-data/": DEMO_DATA } });
  const browser = await launch();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wp-al-spec-"));
  try {
    const { ctx, page, errors } = await openUi(browser, srv);
    await page.click("#tab-settings");
    await page.waitForSelector('[data-testid="al-card"]');
    const pick = async (name, text) => {
      await page.setInputFiles('[data-testid="al-file"]', { name, mimeType: "text/plain", buffer: Buffer.from(text, "utf8") });
      await page.waitForSelector('[data-testid="al-import"]');
      await page.waitForFunction(() => !/Reading/.test(document.querySelector('[data-testid="al-import-status"]')?.textContent || "Reading"), null, { timeout: 30000 });
    };
    const close = async () => { await page.keyboard.press("Escape"); await page.waitForSelector('[data-testid="al-import"]', { state: "detached" }); };
    const apply = async () => {
      await page.click('[data-testid="al-import-apply"]');
      await page.waitForSelector('[data-testid="al-import"]', { state: "detached", timeout: 60000 })
        .catch(async (e) => { throw new Error(`${e.message}\n${await page.textContent('[data-testid="al-import"]').catch(() => "")}`); });
    };
    // CSV with errors: per line, Apply disabled, the live summary says so
    await pick("bad.csv", "ip,reason,expires\n203.0.113.7/24,x,\n10.0.0.0/15,y,\n198.51.100.1,z,2027-02-30\n");
    const errs = await page.$$eval('[data-testid="al-errors"] tbody tr', (rs) => rs.map((r) => [...r.cells].map((c) => c.textContent)));
    assert.deepEqual(errs.map((r) => [r[0], r[2]]), [["2", "host_bits"], ["3", "too_broad"], ["4", "expires"]]);
    assert.match(errs[0][3], /did you mean 203\.0\.113\.0\/24/);
    assert.match(await page.textContent('[data-testid="al-import-status"]'), /3 errors, Apply disabled/);
    assert.ok(await page.isDisabled('[data-testid="al-import-apply"]'));
    assert.equal(await page.getAttribute('[data-testid="al-import-status"]', "aria-live"), "polite");
    await close();
    // text, Merge: 2 added
    await pick("ok.txt", "# lab\n198.51.100.23  expires=2027-01-31  # scanner\n192.0.2.10 # pentest\n");
    assert.equal(await page.textContent('[data-testid="al-n-added"]'), "2");
    await apply();
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="al-table"] tbody tr').length === 2, null, { timeout: 30000 });
    // JSON with a forbidden key: refused
    await pick("x.json", '{"version": 1, "entries": [{"ip": "203.0.113.9", "__proto__": "x"}]}');
    assert.match(await page.textContent('[data-testid="al-errors"]'), /forbidden_key/);
    assert.ok(await page.isDisabled('[data-testid="al-import-apply"]'));
    await close();
    // JSON, Merge then Replace: the diff counts
    const j = JSON.stringify({ version: 1, entries: [{ ip: "198.51.100.23", reason: "scanner v2", expires: "2027-01-31" }, { ip: "203.0.113.150", reason: "ARTEX" }] });
    await pick("list.json", j);
    assert.deepEqual([await page.textContent('[data-testid="al-n-added"]'), await page.textContent('[data-testid="al-n-changed"]'), await page.textContent('[data-testid="al-n-unchanged"]')], ["1", "1", "0"]);
    await page.click('[data-testid="al-mode-replace"]');
    await page.waitForFunction(() => document.querySelector('[data-testid="al-n-removed"]')?.textContent === "1", null, { timeout: 30000 });
    assert.match(await page.textContent('[data-testid="al-import-runs"]'), /Applies to 1 open run/);
    await apply();
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="al-table"] tbody tr').length === 2, null, { timeout: 30000 });
    // export: replace with a known file, then each format equals `python -m webprint allowlist export`
    const known = 'ip,reason,expires\n198.51.100.23,"=HYPERLINK(""x"")",2027-01-31\n2001:db8:10::/48,"Monitoring, EU",\n192.0.2.10,Pentest box \u00e9\u2028,\n';
    const knownFile = path.join(tmp, "known.csv");
    fs.writeFileSync(knownFile, known);
    await pick("known.csv", known);
    await page.click('[data-testid="al-mode-replace"]');
    await page.waitForSelector('[data-testid="al-import-broad"]');
    assert.ok(await page.isDisabled('[data-testid="al-import-apply"]'), "a /48 needs the explicit confirmation");
    await page.check('[data-testid="al-import-broad"]');
    await apply();
    for (const fmt of ["csv", "txt", "json"]) {
      const [dl] = await Promise.all([page.waitForEvent("download"), page.click(`[data-testid="al-export-${fmt}"]`)]);
      assert.equal(dl.suggestedFilename(), `webprint-allowlist.${fmt}`);
      const got = fs.readFileSync(await dl.path());
      const want = path.join(tmp, `py.${fmt}`);
      execFileSync("python", ["-m", "webprint", "allowlist", "export", knownFile, "--to", fmt, "--out", want], { cwd: ROOT, stdio: "pipe" });
      assert.equal(got.toString("utf8"), fs.readFileSync(want).toString("utf8"), `${fmt} export equals the Python CLI's`);
      if (fmt === "csv") assert.ok(got.toString("utf8").includes(`"'=HYPERLINK(""x"")"`), "formula escaped");
    }
    // a whitelist.csv dropped on Data opens the preview, not an IR import
    await page.click("#tab-data");
    await page.setInputFiles('[data-testid="file-input"]', { name: "whitelist.csv", mimeType: "text/csv", buffer: Buffer.from("ip,reason\n198.51.100.77,lab\n") });
    await page.waitForSelector('[data-testid="al-import"]', { timeout: 30000 });
    assert.match(await page.textContent('[data-testid="al-import"]'), /whitelist\.csv/);
    await page.waitForSelector('[data-testid="al-n-added"]');
    assert.equal(await page.textContent('[data-testid="al-n-added"]'), "1");
    await close();
    // a reload: the list is in engine storage, not in localStorage or sessionStorage
    await page.close();
    const again = await openUi(browser, srv, ctx);
    await again.page.click("#tab-settings");
    await again.page.waitForFunction(() => document.querySelectorAll('[data-testid="al-table"] tbody tr').length === 3, null, { timeout: 60000 });
    const store = await again.page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)]));
    const evs = await again.page.evaluate(() => window.__evs.join("\n"));
    assert.ok(evs.length > 0, "events were captured");
    for (const a of ["198.51.100.23", "2001:db8:10", "192.0.2.10", "198.51.100.77"]) {
      assert.ok(!store.includes(a), `${a} in web storage`);
      assert.ok(!evs.includes(a), `${a} in an engine event`);
    }
    // the reloaded demo run carries the list (applied after the parity check)
    const s = await again.page.evaluate(() => window.__webprint.api.q("ipsSummary").then((x) => x.allowlist?.entries ?? null));
    assert.equal(s, 3);
    assert.deepEqual([...errors, ...again.errors], []);
  } finally { await browser.close(); await srv.close(); fs.rmSync(tmp, { recursive: true, force: true }); }
});
