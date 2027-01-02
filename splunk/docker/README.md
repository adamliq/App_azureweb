# Docker Splunk end-to-end test (splunk/DESIGN.md section 17)

```
splunk/docker/run_e2e.sh                  # reuse the wp-https container, or create one
RECREATE=1 splunk/docker/run_e2e.sh       # recreate it
KEEP=1 SKIP_LOAD=1 SKIP_BROWSER=1 ...     # keep the work dir / data already indexed / no browser
```

Container `wp-https` (`splunk/splunk:latest`), admin / `Webprint-test-1` (override with
`SPLUNK_PASSWORD`), Splunk Web on https://localhost:8000 and splunkd on https://localhost:8089.
HEC (8088) is not published: `load.py --via-docker` posts from inside the container with
`docker exec ... curl`.

| Step | What | File |
|---|---|---|
| 1 | start or reuse the container; install the `webprint_test` helper app (index `azure`, `mscs:azure:eventhub` props as the Microsoft add-on sets them) | `run_e2e.sh`, `webprint_test/` |
| 2 | synth estate (seed 7) through HEC in the three Event Hub shapes: A one record per event, B `{"body": record, x-opt-...}`, C a whole body (`{"records": [...]}`) per event; plus one 12 KB WAF record | `load.py` |
| 3 | install `splunk/dist/webprint-*.spl` when D's package exists; otherwise the searches run with the generated macros inlined | `run_e2e.sh` |
| 4 | the IR searches over REST export, in one-day slices padded by 3600 s, against `ir.project_record` on the same synth files (multiset of rows, typed JSON cells canonicalised); search timings; skew | `test_e2e.py` |
| 4e | Splunk context: install the test-only ES stand-in `webprint_es_stub/` (indexes `notable`, `risk`, `threat_activity`; a KV ip_intel lookup with `CIDR(ip)` match; a notable macro chain through a get-notable-index macro, a review lookup and status labels), the roles `wp_plain` (no imported roles) and `wp_time` (`srchTimeWin` 30 days), and seed it (Random(42)): notables for 500 live addresses and 203.0.113.150 with review states, adversarial spellings, IPv6 spellings, 60k noise and non-stash events; risk events; threat matches; about 200 000 bare ip_intel rows plus ranges, with the exact hits inserted last. Idempotent per index | `ctx_e2e.py seed` |
| 5 | the Python engine (`ir.run`: baseline, tune --apply, detect --detail) on the SPL IR and on the projected IR: canonical reports and tune output byte-equal | `test_e2e.py` |
| 5b | the browser ingest layer in Node: `SplunkSource` plan (census, skew), slices streamed by export and again by search jobs, records equal to the projection | `ingest_e2e.mjs` |
| 5e | 0.1.8 job path and role quotas (creates the role and user `wp_q1`, 1 search, 20 MB): J1 job path = export path (kept records, web and extras); J2 a 700k-row job with `max_count`; J3 a forced finalize (why finalized jobs are split and re-run); J4 DELETE frees the job's disk; J5 quotas read as admin, `wp_plain` (own role; another role gives 403) and `wp_q1` (completes with C = 1, and with a stale C = 2 Splunk queues the second search) | `jobs_e2e.mjs` |
| 5f | 0.1.8 sampled baseline: J6a the SPL window clause keeps the same records and sends fewer rows; J6b Asia/Kolkata plans the same census, 900 s census and blocks as UTC | `budget_e2e.mjs` |
| 5g | 0.1.9 sliced baseline build (Node, the engine against the real search API): 5g-1 the cell plan with the window clause keeps 0.1.8's edge-pad set; 5g-2 the macros digest (`data/macros` as admin and `wp_plain`, API and Splunk Web proxy path; a probe macro changes and restores it); 5g-3 late data (`| collect` copies into one cell: its census changes, it is fetched again, the rest reused, the state = a build without a store); 5g-4 the census, cells and plan key for users in Asia/Kolkata and America/New_York, also across the US DST change; 5g-5 the sliced build = the one-shot (state digest), and the stored build again reuses every cell. `--steps` runs a subset | `sliced_e2e.mjs` |
| 5c | the browser's `ContextFetcher` in Node as admin: probes, the ip_intel pre-pass, the fed run (`runIr` with the context input), scope and post-pass; then variant A2 (exact match), plan `noterm`, IPv6, `prefix_search`, a WARN message, `wp_plain` and `wp_time` | `ctx_e2e.mjs` |
| 5d | checks every 5c result against the seed (notables per address and rule with prior/in/after, risk, owner classes, the guard, A2 = C), the SPL semantics the builders rely on, the probe and pre-pass cost (variant C at the P7 cap within 60 % of the IR web search; `--big`: 1M bare rows read as too large), Python `ir.run(context_input)` = JS `runIr` byte for byte, WEB-031 only on fed addresses, and UX29 (notables, risk and threat matches change only `report.context` and rows' `ctx`) | `ctx_e2e.py check` |
| 6 | the installed app in Chromium (WebGPU on SwiftShader, logged in): for each rung `gpu, wasm, js, single, main, auto`, the Data view drives config, Plan, Build, Tune, Apply, Analyse from Splunk; the canonical report must equal step 5's byte for byte; GPU really used; "Copy LLM prompt" = `analyst.build_prompt`; screenshots of every view into `splunk/app/` (deviceScaleFactor 2); on the first rung also *Use baseline* off on the Analyse one IP card (`data-use-baseline`), the job panel mid-run on the full Analyse with Details open (`job-panel`) and the memory preflight dialog with the tab's budget set below the live day's estimate (`memory-preflight`: refused before any fetch, Close, the budget restored, no run added); every finished job's summary is dismissed before a screenshot; the classic view boots | `page_e2e.cjs` |
| 6b | Splunk context in the page (rung js): turn it on over RPC, analyse, check the tile, the ES column, the TI tags, the gap list, the Investigate panel (scored / context only, same-origin Incident Review link with `rel="noopener noreferrer"`, text only), the settings probe, no off-origin request, the notables table with no column cut, the Assets ES context marks (legend, Table header marks, no mark reading 0, the detail's compact line); the page's canonical report equals Python's run on the page's exported context input; screenshots `context-threat-ips` (dark and light), `context-ip-panel`, `context-asset-marks`, `context-settings`, `context-unavailable` (`wp_plain`) | `ctx_page_e2e.cjs`, `ctx_e2e.py page` |
| 7 | AppInspect gate (summary appended to `RESULTS.md`) | `splunk/ui/tools/appinspect.sh` |

Results of the last run: `RESULTS.md` (steps 4-5 written by `test_e2e.py`; 5b, 5e, 5f, 6 and 7
appended by `ingest_e2e.mjs`, `jobs_e2e.mjs`, `budget_e2e.mjs`, `page_e2e.cjs` and `run_e2e.sh`).
Without docker, `splunk/ui/test/mock/mocksplunk.mjs` stands in for splunkd's job, results and
role endpoints (with the role quotas, faults and 429 storms) for the unit tests, the browser
spec `baseline_budget.spec.cjs` and `tools/bl_scale.mjs`.

`CTX=0` skips steps 4e, 5c, 5d and 6b; `CTX_BIG=0` skips the 1M-row ip_intel pre-pass of 5d
(about 10 minutes). `webprint_es_stub/` is a test fixture only: it is never packaged, and the
app itself ships no ES names in `default/` (`check_package.mjs`).

Notes:

* `test_e2e.py` always inlines the generated macros: `webprint.ir fetch` searches through
  `/services/` (the search app), where the app's macros are invisible (`export = none`). Steps 5b
  and 6 search in the `webprint` namespace and so use the installed macros.
* `page_e2e.cjs` bumps Splunk Web's static cache (`/en-US/_bump`) after logging in: a reinstall
  of the same version otherwise keeps serving the old bundles.

Manual pieces:

```
python3 splunk/docker/load.py --synth DIR --token TOKEN --via-docker wp-https [--big]
python3 splunk/docker/test_e2e.py --work DIR --synth DIR/synth --inline-macros --results OUT.md
node splunk/docker/ingest_e2e.mjs --work DIR --inline-macros
node splunk/docker/jobs_e2e.mjs --inline-macros --out DIR/jobs_e2e.json --results splunk/docker/RESULTS.md
node splunk/docker/budget_e2e.mjs --inline-macros --out DIR/budget_e2e.json --results splunk/docker/RESULTS.md
REPORT_PY=DIR/report_spl_py.json CONFIG=DIR/synth/config.json RUNGS=gpu,js node splunk/docker/page_e2e.cjs
SPLUNK_PASSWORD=... python -m webprint.ir fetch --url https://localhost:8089 --user admin --password-env SPLUNK_PASSWORD --insecure \
    --inline-macros --earliest 2026-12-14T00:00:00Z --latest 2026-12-15T00:00:00Z --out DIR/ir
```

`ingest_e2e.mjs` sets `NODE_TLS_REJECT_UNAUTHORIZED=0` for its own process only (the container's
self-signed certificate); nothing in the app does.
