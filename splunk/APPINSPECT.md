# AppInspect gate

Webprint is a Splunk Cloud app, so every package must pass Splunk AppInspect before it ships.
The gate is `sh ui/tools/appinspect.sh` (or `npm run gate` in `splunk/ui`, which builds, packages
and runs the heuristic `tools/check_package.mjs` first). It runs two passes on
`splunk/dist/webprint-<version>.spl`:

    splunk-appinspect inspect <pkg>.spl --mode precert --included-tags cloud
    splunk-appinspect inspect <pkg>.spl --mode precert --included-tags private_victoria

A pass needs 0 error, 0 failure and 0 future_failure. A warning passes only if its check name is
listed in the "Justified warnings" section below with a reason. Anything else fails the gate.
The JSON reports are written to `splunk/dist/appinspect-cloud.json` and
`splunk/dist/appinspect-victoria.json`.

The script uses `splunk-appinspect` from PATH, else the program named by `WEBPRINT_APPINSPECT`,
else it creates `splunk/.venv-appinspect` and installs `splunk-appinspect==4.4.1` there. The
Python test `tests/test_splunk_app.py` runs the gate when AppInspect is available and skips it
otherwise.

## Latest result

splunk-appinspect 4.4.1, package `webprint-0.1.0.spl` (2026-12-19, with the CISA ARTEX indicator
table and the Assets tab; the package installed and tested in `docker/RESULTS.md`). The Assets
tab adds no host, dependency or permission: its only links are Azure portal anchors built from
strict resource ids (`https://portal.azure.com/#resource/subscriptions/...`, `rel="noopener
noreferrer"`), opened by the user; nothing is fetched from them. Splunk context (2026-12-19,
`docker/RESULTS.md` step 7 of the context run) adds no dependency either: no `app.manifest`
dependency or `requires` on Enterprise Security, no saved search, lookup, collection or
capability; `macros.conf` gains only the generated `webprint_ctx_web_ips` and
`webprint_ctx_extra_ips` (webprint's own data, `export = none`). `tools/check_package.mjs` now
fails if a `default/*.conf` names the notable macro, ip_intel, `index=notable`, `index=risk` or
threat_activity, or if a `webprint_ctx_*` stanza in `default.meta` is exported; the ES searches
are built at run time in the browser, against the user's own role. The warning list was
grepped: still only the CISA indicator addresses under `check_hostnames_and_ips`. The counts are
unchanged, and unchanged again on 2026-12-24 (`webprint-0.1.1.spl` with the CISA table wp-r18-v1
encoded in the bundles: the CISA addresses are now reported from `default/macros.conf` only):

| Tag set          | error | failure | future_failure | warning | success | not_applicable | skipped |
|------------------|------:|--------:|---------------:|--------:|--------:|---------------:|--------:|
| cloud            |     0 |       0 |              0 |       1 |      96 |            150 |       1 |
| private_victoria |     0 |       0 |              0 |       1 |      94 |            148 |       1 |

The per-IP time lapse and graph filtering (2026-12-25, `webprint-0.1.1.spl`) give the same counts
(cloud 0/0/0, 1 warning, 96 success; private_victoria 0/0/0, 1 warning, 94 success; the warning is
still only `check_hostnames_and_ips`). They add no file to the package (the new modules are in
`webprint.js`), no host, endpoint, dependency, permission or storage key: the time lapse is a view
query over the report already in the page, links carry only a validated address, and nothing is
fetched or sent. `test/package.test.mjs` checks their sources for dynamic code, network calls,
HTML strings and inline handlers, and browser storage, and that the built page carries both.

The IP allow-list (2026-12-26, still 0.1.3; DESIGN.md section 29, splunk/DESIGN.md section 27)
adds no file to the package either: its UI and engine modules are in `webprint.js` and
`engine.host.mjs`, and it adds no conf stanza, lookup, KV store collection, REST endpoint, host,
dependency or permission. The list is kept in the engine's own per-user browser storage
(`settings/allowlist.json`, OPFS), never in `localStorage`, and nothing is sent to Splunk or
anywhere else. Imported files are parsed as untrusted text (size, line and entry limits, strict
IP/CIDR grammar, `__proto__`/`constructor`/`prototype` keys refused) and CSV exports are
formula-escaped. `test/package.test.mjs` checks its sources for dynamic code, network calls,
HTML strings, inline handlers and web storage, that the built bundles carry it, and that the
package has no allow-list file of its own.

The 0.1.7 work (2027-01-01, still packaged as `webprint-0.1.6.spl` until the release; DESIGN.md
section 31, splunk/DESIGN.md section 29) gives the same counts: cloud 0 error, 0 failure, 0
future_failure, 1 warning, 96 success, 150 not_applicable, 1 skipped; private_victoria 0/0/0, 1
warning, 94 success, 148 not_applicable, 1 skipped. The warning is still only
`check_hostnames_and_ips`. It adds no file to the package: the new engine modules (`marks.js`,
`artex.js`, `traffic.js`, `kql.js`) and the Workers view are in `engine.host.mjs` and
`webprint.js`, and the second demo report lives only in `docs/demo`, not in the app. It adds no
host, endpoint, dependency, permission, lookup, collection or saved search. `macros.conf` gains
only generated, unexported macros: the Application Gateway categories in the web macros, and
`webprint_extra_terms_marks`, `webprint_ir_extras_pre_marks`, `webprint_ir_extras_marks`,
`webprint_ir_extras_marks_nocisa` and `webprint_extras_census_marks` for the marks-only sources
(off by default). The KQL file is a Blob download through `download.js`; nothing is sent to
Sentinel or anywhere else. Every new regex is Python's ASCII source translated by `pyre.js`
(lookbehind as already shipped, no `v` flag), and no code is generated at run time. The
heuristic check still warns only on the long bundle lines and the description length; the
synthetic tool, credential-artefact and web-shell names are built from fragments or r18-encoded,
and `tools/av_scan.mjs` (default, `--demo`, `--repo`) passes.

The 0.1.8 work (2027-01-01, baseline at scale; still packaged as `webprint-0.1.7.spl` until the
release; splunk/DESIGN.md section 30) gives the same counts: cloud 0 error, 0 failure, 0
future_failure, 1 warning, 96 success, 150 not_applicable, 1 skipped; private_victoria 0/0/0, 1
warning, 94 success, 148 not_applicable, 1 skipped. The warning is still only
`check_hostnames_and_ips` (the justified 169.254.169.254 signature and the CISA addresses). It
adds no file, conf stanza, macro, lookup, collection, saved search, capability, dependency or
host, and **no custom REST endpoint** (no `restmap.conf`). The browser calls only built-in
splunkd endpoints through Splunk Web's own proxy (`/<locale>/splunkd/__raw/servicesNS/<user>/
webprint/...`), with the analyst's own session:

| Endpoint | Method | Why |
|---|---|---|
| `search/jobs` | POST | dispatch an IR slice as a normal job with the app's own sid (`id=webprint_ir_<nonce>_<seq>_<attempt>`, charset validated), `ttl`, `auto_cancel`, `max_count` |
| `search/jobs/<sid>` | GET, DELETE | job status (and finding a job whose dispatch reply was lost); delete every job on finish, failure and Cancel |
| `search/jobs/<sid>/control` | POST | `touch` while paging, `cancel` a stalled job |
| `search/v2/jobs/<sid>/results` | GET | results as CSV pages (`output_mode=csv`, `offset`, `count`) |
| `search/v2/jobs/export` | POST | the 0.1.7 export path (kept behind an ingest option) and the census searches |
| `search/jobs` (listing) | GET | the user's own running searches and the disk they hold (the quota read) |
| `authentication/current-context` | GET | the user's roles, to read their quotas |
| `authorization/roles/<role>` | GET | `srchDiskQuota`, `srchJobsQuota`, `cumulativeSrchJobsQuota`, `srchMaxTime` of the user's roles (403 falls back to Splunk's defaults) |

Role and user names appear only inside request paths; they are never stored, logged or shown.
Every SPL text is built from the generated macros and validated integers (the window clause
of a sampled baseline is `_time` bounds as integers; `macros.conf` is unchanged). No `eval`,
`new Function` or inline script; `localStorage` gains only `webprint:sampleMinPct` (a number).
`tools/av_scan.mjs --demo` and `--repo` pass (clamav: 0 detections); the mock Splunk and the
generators are plain JS and their data is made at run time, never committed.

The 0.1.9 work (2027-01-02, baseline in slices; still packaged as `webprint-0.1.8.spl` until
the release; splunk/DESIGN.md section 31) gives the same counts: cloud 0 error, 0 failure, 0
future_failure, 1 warning, 96 success, 150 not_applicable, 1 skipped; private_victoria 0/0/0, 1
warning, 94 success, 148 not_applicable, 1 skipped; the warning is still only
`check_hostnames_and_ips`. It adds no file outside the bundles, conf stanza, macro, lookup,
collection, saved search, capability, dependency or host, and no custom REST endpoint. What it
adds:

| Use | Endpoint or API | Why |
|---|---|---|
| the app's macros, for the slice cache key | `data/macros` (GET, the app namespace), else `configs/conf-macros` (GET) | a stored slice is reused only while the `webprint*` macros that made its searches are unchanged; a role that cannot read them turns reuse across builds off (`cache_off_macros`), resume still works |
| stored slices of a baseline build | OPFS (`navigator.storage.getDirectory()`, sync access handles in the worker), under the user's own directory | resume and reuse; the slices hold entity addresses, expire after 48 h without use (Settings), are removed with Delete baseline, Clear and on quota pressure (checked before each write), and are never written to `localStorage` |
| one build per baseline across tabs | Web Locks (`navigator.locks`) | a second tab sees "being built in another tab" |
| gzip of the stored blocks | fflate 0.8.2 (MIT, bundled; THIRD-PARTY-NOTICES.txt) | a synchronous gzip in the worker (the finalize reads one block at a time) |

`localStorage` gains only `webprint:blCacheTtlH` (a number). No `eval`, `new Function`, inline
script or string timer; the heuristic check (`tools/check_package.mjs`) passes with the usual
two warnings (long bundle lines). `tools/av_scan.mjs --demo` and `--repo` pass (clamav: 0
detections). Without OPFS, or on a plain-HTTP origin, the build keeps its slices in memory and
nothing is stored.

The skipped check is `check_for_valid_package_id`. It applies only to packages that ship an
`app.manifest`. Webprint does not ship one; `app.conf` carries `[package] id = webprint`.

## Justified warnings

- `check_hostnames_and_ips` (cloud and private_victoria): the CISA indicator addresses (below), and
  "PRIVATE IP 169.254.169.254 is found in
  appserver/static/pages/engine.host.mjs". This is the cloud instance-metadata address, and it is
  a *detection signature*, not a host the app talks to. The Python engine's route classifier
  (`webprint/route.py`, ported to `src/engine/route.js`) marks a request whose URL contains it as
  a server-side request forgery attempt (payload kind `ssrf`), because attackers aim SSRF at that
  address to steal managed-identity tokens. The engine must keep the literal to give the same
  answer as Python, and nothing in the app opens a connection to any address (every fetch is
  relative to Splunk Web; `tools/check_package.mjs` enforces it). Splitting the string to hide it
  from the scanner would defeat the check, so it is listed here instead.
  The same warning also names "PRIVATE IP 10.0.0.0 is found in appserver/static/pages/webprint.js".
  That is the first entry of the engine's private and bogon range tables (`src/engine/net.js`,
  the port of the tables in `webprint/config.py` and `webprint/parser.py`: `10.0.0.0/8`, `172.16.0.0/12`, ...), which classify client
  addresses. The UI bundle includes them since the IP search and Investigate view
  (`src/engine/lookup.js`) parse and group addresses in the page. They are data, never a host
  the app connects to.

Reviewed public ranges in the engine bundle that AppInspect does not flag but
`tools/check_package.mjs` would (they are allowed there by `REVIEWED_CONFIG_RANGES` in
`tools/rules.mjs`): `66.249.64.0/19`, `157.55.39.0/24`, `207.46.13.0/24` and `40.77.167.0/24`
(search-engine crawler ranges, `DEFAULT_GOOD_BOT_CIDRS`) and `147.243.0.0/16` (Azure Front Door's
backend range, `DEFAULT_AFD_BACKEND`). They are Python config defaults that classify traffic;
nothing connects to them. Likewise `schemas.microsoft.com` and `schemas.xmlsoap.org` appear only
inside the JWT claim-type URIs that the Entra parser reads as keys.

**CISA ARTEX indicator table (shipped IOC list).** Both bundles (`engine.host.mjs` and, for the
prompt and report text, `webprint.js`) carry the compiled indicator table of CISA's Sigma rule 261455 r1v1 (ARTEX, TLP:CLEAR; rule file sha256
`96969c4fa87c60628847d2c47c1352b588de9ca61674187b0eff39a9bf7a0767`, table `c261455@fceb8a6c854a`),
and `default/macros.conf` carries the same values as `match()` patterns in the `webprint_cisa_*`
macros. The table holds 209 public IPv4/IPv6 addresses, 7 shared-egress CIDR ranges (Cloudflare
/ WARP), 12 domains, hashes, user agents and tool names. They are detection data: they are matched
against log fields (in the browser, and in the search), never contacted, and every fetch of the app
is relative (enforced by `tools/check_package.mjs`). Since the AV hygiene change (below) the
bundles carry the table only in the wp-r18-v1 text encoding, so no indicator address appears in
a script any more: the CISA addresses are left only in `default/macros.conf`. Up to
0.1.1-09dfe21, AppInspect 4.4.1 reported them under the same justified
`check_hostnames_and_ips` warning, as "PUBLIC IP <address> is found in
appserver/static/pages/engine.host.mjs" (300 messages in each pass, 276 of them suppressed in the
report). Now the same warning names them as "PUBLIC IP <address> is found in
default/macros.conf:78" (the `webprint_cisa_extras` definition; 21 of the 25 messages listed in each
pass, 2026-12-24), next to the metadata and range addresses above. It stays a warning: the pass
still has 0 error, 0 failure and 0 future_failure. The stricter local gate also catches them: `tools/check_package.mjs` allows a dotted address
or a URL host only when it occurs in a compiled CISA table under `src/engine/generated/`
(`rules.mjs` `cisaTables`) and only in a file that carries that table's digest, instead of 209
entries in `REVIEWED_CONFIG_RANGES`; any other new address still fails. The attribution is in
`THIRD-PARTY-NOTICES.txt` ("Third-party data: cisa-261455", checked by `check_package.mjs`) and
the repository's `NOTICE`.

If another warning appears, list its check name here in backticks with the reason it is safe.
The gate script reads this file.

## AV / Defender hygiene

Antivirus engines (Microsoft Defender in particular, when an admin downloads or unpacks the
.spl on Windows) judge files by signatures and heuristics, not by intent. A detection app that
ships an IOC catalogue and attack-signature literals looks, to a byte scanner, like the things
it detects. A scan of 0.1.1-09dfe21 (ClamAV with heuristic and PUA alerts, YARA signature-base,
Elastic protections-artifacts, ReversingLabs and Yara-Rules) found 0 detections; the changes
below remove the most likely heuristic triggers anyway, and keep them out with a gate.

- **The CISA table is stored encoded (wp-r18-v1).** `python -m webprint.rules compile` writes
  `src/engine/generated/cisa_<prefix>.json` as `{encoding, prefix, digest, table}`. Every string
  value of `table` (keys are kept) is ROT13 on letters, ROT5 on digits, `.` and `~` swapped, then
  reversed by code point (`webprint/rules/compile.py` `r18`, `src/engine/r18.js`). The transform
  maps one code point to one and is its own inverse. `digest` is still the sha256 of the
  *plaintext* canonical table, so the tag `c261455@fceb8a6c854a`, IR f29, the SPL cells, the
  `webprintCisa` keys and every report are unchanged. `src/engine/cisa.js` decodes a table
  lazily, once per realm, the first time a matcher or `TABLES.<prefix>` reads it; the result is
  deep-equal (key order included) to the plaintext table, checked against Python's
  `webprint/rules/compiled/c261455.py` in `test/cisa.test.mjs`. Decoding is a string map: no
  `eval`, `Function`, `atob`, `blob:` or `fetch`. This is **not a security control**: anyone can
  decode it, and it hides nothing from a reviewer. It is not base64, XOR or gzip on purpose: those
  raise entropy and look like a packed payload, while wp-r18 keeps ordinary JSON text (about
  4.7 bits/byte) and turns no value into a valid-looking public address (the `.`/`~` swap).
- **No JNDI lookup literal (`$` followed by `{jndi:`) in the bundles or the source.** The JNDI
  payload exemplar of `src/engine/route.js` is built with `["$", "{jndi:"].join("")`, which
  esbuild does not constant-fold (it folds `+`, template literals and `String.fromCharCode`);
  `webprint/route.py` builds it with `"".join(["$", "{jndi:"])`, and the Python and JS tests
  build their JNDI strings the same way. The runtime value is the same, so redaction and the
  reports are unchanged.
- **No working LOLBin command line or DDE payload in the repo.** The synthetic Defender process
  events of `webprint/synth.py` join their command lines from parts, and the certutil download
  line is defanged (`hxxp://`): `certutil ... -urlcache` still gives the `download` verb, so the
  demo reports are unchanged (full `6bbae5619e19`, targeted `ad0b392bef44`, cold
  `59553fa0fc85`), while the demo data (`docs/demo/data/live_extras.wpir.csv.gz`) no longer
  matches certutil-download or four-of-a-kind Windows recon signatures. The CSV escaping test of
  `test/timeline.test.mjs` joins its DDE-style note at runtime; the allow-list CSV tests use only
  `=HYPERLINK("x")` and `=SUM(A1)`.
- **A banner comment** opens both bundles: the app, the file's role and the build script, no URL.
- **The gate, `tools/av_scan.mjs`** (`npm run avscan`, or `npm run avscan -- <file.spl>`; it also
  runs inside `node build.mjs` on the bundles and inside `tools/check_package.mjs` on the
  package, so `npm run gate` and `npm run release` fail on a finding). It fails on: CISA plaintext
  (an indicator value or needle of 6+ characters, the rule title or description, an ipset or
  egress entry) anywhere in the package except `default/macros.conf` inside the
  `webprint_cisa_core`, `webprint_cisa_web` and `webprint_cisa_extras` stanzas, the rule title in
  `THIRD-PARTY-NOTICES.txt` (attribution) and three reviewed ordinary words; a curated trigger
  list (EICAR, AMSI/ETW bypass names, the LSASS credential dumping tool family, PowerShell download
  cradles and encoded command lines, certutil downloads, the JNDI literal, webshell bodies,
  reverse shells, miner markers, DDE / CSV formula payloads (a formula cell that pipes to a program,
  the DDE field code, the DDE, MSEXCEL and WEBSERVICE spreadsheet functions), base64 PE/ELF/gzip/zip headers); any base64 run of 1000+ characters and any base64
  WebAssembly module except the one inline kernel, pinned by the sha256 of its bytes
  (`WASM_SHA256`). It joins esbuild's line continuations first, so it checks what the minifier
  wrote, and the text as stored as well (a needle may end in a backslash). Each CISA string is
  looked for as written and in the forms a string literal gives it (backslashes doubled, quotes
  escaped, non-ASCII characters as `\uXXXX` in either hex case), in each file read byte for byte
  and, when it holds non-ASCII bytes, decoded as UTF-8, so the non-ASCII console strings and the
  Windows paths are caught in a README, a `.conf` and a bundle alike. Its own pattern list is stored wp-r18 encoded, so the scanner is not a trigger file
  itself. When `clamscan` is on PATH the CLI also runs ClamAV with `--heuristic-alerts
  --detect-pua` on the files and fails only on a detection.
- **Two more profiles of the gate.** `node tools/av_scan.mjs --demo` scans the GitHub Pages demo
  (`docs/demo`) with every `.gz` member decompressed, since Defender unpacks gzip: the curated
  triggers everywhere, the CISA plaintext check on the bundles only (the demo's report data shows
  the matched rule's text by design). `node tools/av_scan.mjs --repo` scans the git-tracked
  engine, tests, docs, rules, Docker harness and Markdown (`REPO_ROOTS`), `.gz` members
  decompressed, for the curated triggers only (the Python engine and the tests carry the
  plaintext tables, and the IR fixtures long synthetic runs, on purpose), because a Windows clone
  is scanned as a whole. `test/av_scan.test.mjs` runs the repo profile, so `npm test` fails when
  a trigger string lands in the checkout; build trigger strings a test needs at runtime (joined
  from parts, or wp-r18 encoded as that test does).
- **Synthetic attack payloads are assembled from fragments** (extended 2026-12-31, DESIGN.md 30).
  The ARTEX probe's per-route rephrasings and the look-alike actors in `webprint/synth.py`, the
  reaction and payload-shape vectors (`webprint/rvectors.py`, `generated/react_vectors.json`)
  and the tests build every injection-like string at run time from short parts; no literal
  payload is written to a source file. The generated vector file holds the assembled test
  queries as data; it and the demo data are covered by the default, `--demo` and `--repo`
  profiles, which pass.
- **Justified as they are.** `default/macros.conf` keeps the CISA values in plaintext: Splunk's
  `match()` needs the literal regex at search time, and a lookup would need `lookups/`, which the
  package layout forbids; `.conf` files are inert data. The inline base64 WebAssembly (DESIGN.md
  D11) is a 579-byte module with `score_*` and `probe` exports and no imports, pinned by the gate.
  The one `URL.createObjectURL` use is the user-initiated report and CSV download
  (`src/ui/download.js`, `.json`/`.csv`/`.txt` only). Single tool and shell names inside the
  engine's regexes and sets (`powershell.exe`, `cmd.exe`, scanner user agents) are detection
  vocabulary, not command lines, and are not flagged.
- **Windows check before a release.** Extract the .spl on a Windows machine (tar -xzf) and run
  `"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File <dir> -DisableRemediation`,
  then `Get-MpThreatDetection` in PowerShell. `-DisableRemediation` reports without
  quarantining. On a false positive, submit the file as a software developer at the Microsoft
  Security Intelligence (WDSI) file submission page, with the app name, version and the .spl
  sha256, and note the result in the release notes.

## What the app avoids, and why it passes

- **No server-side parts.** There is no `web.conf`, `server.conf`, `inputs.conf`, restmap, custom
  REST handler, modular input, script or binary. The only conf files are `app.conf` and
  `macros.conf`.
- **No dynamic code.** The bundles have no `eval`, `new Function`, string timers, `blob:` or `data:`
  scripts, `importScripts` or remote imports. `ui/build.mjs` and `tools/check_package.mjs` both
  enforce this. WebAssembly is compiled only inside `engine.host.mjs`, from bytes embedded in the
  bundle.
- **No external loads.** There are no CDN, font or analytics hosts. All fetches are relative to
  the app's own static directory or go to the Splunk REST API on the same origin.
- **Workers.** Workers are started only as
  `new Worker(\`${base}engine.worker.mjs\`, {type: "module"})` from the app's static directory.
- **Packaging.**
  - The archive is reproducible: sorted entries, owner 0:0, files 644 and directories 755.
  - There are no hidden files, no `local/` directory and no `local.meta`.
  - Tar mtimes come from `SOURCE_DATE_EPOCH`, or the last git commit, or 0.
  - The gzip header is fixed.
- **Permissions.** `metadata/default.meta` makes every macro readable by all roles, writable by
  `admin` and `sc_admin`, and not exported.
- **Demo data.** Demo data uses only the documentation address ranges 192.0.2.0/24,
  198.51.100.0/24 and 203.0.113.0/24. Demo data ships only in the GitHub Pages demo, never in the
  app.
