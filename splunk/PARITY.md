# webprint Splunk app: parity of the browser engine with the Python engine

Written 2026-12-17 by assignment B. Covers the JS port in `splunk/ui/src/engine/` and the tests
that check it against `webprint` (Python). The rules are in `DESIGN.md` sections 5.2 to 5.6.

## Status

On the same IR files, config and pattern library, the JS engine's default flow gives the same
bytes as `python -m webprint.ir run` after the canonical form (5.3). That flow is: build the
baseline, tune and apply the suggested threshold, then run detect with detail and the
heuristic analyst. The full report matches, pattern blocks included, and so does `tune`.
`results` also matches where Python produces it.

| Check | Where | Result |
|---|---|---|
| Generated files (`generated/*.json`) equal a fresh `webprint.jsexport` run | `tests/test_js_parity.py::test_generated_files_current` | pass |
| Tolerance file well-formed, every entry has a reason | `test_tolerances_file_is_valid` | pass |
| Demo IR (synth-7): report and tune byte-identical | `test_demo_report_identical` | pass |
| Demo IR: JS report sha256 equals Python's and `docs/demo/data/manifest.json` | `test_demo_digest_matches_manifest` | pass |
| Demo IR, stage by stage: every baseline and live `SessionAgg`, every fingerprint, every vector (indices and float32 bits) | `test_demo_stage[...]` (4) | pass |
| Second estate (synth seed 3, 4 days) in 9 variants: default, `ip+ua` entities, `learn`, patterns off, and each pattern layer turned off in turn (library, motifs, archetypes, campaigns, extras) | `test_estate3_variant[...]` (9) | pass |
| Python behaviours (5.4): float text, `int()`/`float()` of text, code-point order, regex, URL decoding, hashes, time, MT19937, `fsum`, numpy pairwise sums | `splunk/ui/test/py.test.mjs` against `generated/vectors.json` | pass |
| Engine units: routes, library version, a keep-all pattern match against Python, campaign band keys and kill chains, archetype constants and fit determinism, config checks, gzip input, the host session end to end on the demo | `splunk/ui/test/engine.test.mjs` | pass |
| Reaction to failures, AI fidelity and High fidelity (DESIGN.md 30): reaction streams, packs and payload shapes; the High-fidelity selection, exports and reason lists; the demo's exports JS against Python | `test/react.test.mjs`, `test/hifi.test.mjs`, `test_hifi_exports_identical` (section below) | pass |

`pytest tests/test_js_parity.py`: 17 passed, about 150 s. Node needs version 22 or later;
without it the parity tests skip. On the demo, the JS flow takes about 11 s and Python takes
about 23 s.

The canonical report sha256 of the demo is
`88b00be60f3d503a200bd1302fab29a371c2740a19dd85b26c0df5d446ad833d`, the value in the demo
manifest (regenerated for 0.1.7: Application Gateway, traffic features, payload structure S,
`report.artex`, `report.ips` version 6).

## In Splunk, on every compute rung (integration, 2026-12-17)

`splunk/docker/page_e2e.cjs` drives the installed app in Splunk Web over HTTPS (Chromium, WebGPU
on SwiftShader): the baseline and live windows are pulled from Splunk by the page itself, and the
run's canonical report is compared byte for byte with `ir.run` on the same SPL output. Result:
**identical on `gpu`, `wasm`, `js`, `single`, `main` and `auto`** (1267 sessions, 462 anomalies,
13 740 092 bytes), with 9 548 queries scored on the GPU and 0 CPU re-runs. The "Copy LLM prompt"
text equals `analyst.build_prompt` for all 462 anomalies. See `docker/RESULTS.md`.

Integration fixes that this run found:

* **The pipeline ignored the compute ladder.** `detect`, `tune` and the cluster links called the
  store with the ladder's `Runtime` as a bare scoring runtime, which it is not, so every rung
  scored in-process on the CPU (the reports were equal, trivially). `pipeline.js` now calls
  `Runtime.searchMany`, `Runtime.loo` and `Runtime.links` (GPU or pool shards, a lost GPU drops
  one rung) and keeps the in-process path for a missing runtime. `test/integration.test.mjs`
  checks that the three go through the ladder and that the report is unchanged.
* **No Splunk path.** `buildBaseline` and `detect` with a `plan` threw. They now plan the slices
  (`planIr`), stream them through Splunk Web's splunkd proxy (`src/ingest/collect.js`, the
  session's CSRF key, export with the jobs fallback, retried slices never counted twice) and
  read the chunks with their slice windows.
* `prompt` (new): `src/engine/prompt.js` ports `analyst.build_prompt` from tables that
  `webprint/promptexport.py` (new file) writes to `generated/prompt.json`.

## Targeted runs: one IP or range (2026-12-18)

A targeted run (`splunk/DESIGN.md` 22, `DESIGN.md` 24) analyses only the sessions of a target's
addresses against the full baseline. The JS half:

* `src/engine/target.js` is the port of `webprint/target.py`: the grammar (`splitItems`,
  `parseTargets`, the error codes), `Target` (`keep`, `keepEntity`, `coversNet`, `claims`,
  `payload`, `report`) and the constants. It imports only `net.js` and `pystr.js`.
* `plan.js` filters the views where they are emitted (`emitViews`, after the joins), with the
  counters `target_requests`, `target_other_requests` and `target_claimed_requests`.
  `pipeline.detect` skips CLUSTER, `patternrun.js` skips populations and emerging and omits the
  archetype `status`, and `report.target` is set. A targeted run never learns and never settles
  the state.
* `ingest/spl.js` builds the targeted searches (`targetTerms`, `targetWhere`, `targetWebSearch`,
  `targetCensusSearch`, `irSearch(kind, defs, {target})`, `censusSearch(defs, {target})`) and
  holds `targetRowKeep`, the port of `ir.target_row_keep`.
* Without a baseline (22.12): `State.cold`, `detect(run, st, {baseline: false})` (no OUTLIER,
  null nn scores and `thresholds.outlier`), `fingerprintAgg(..., {cold})` (no novelty pass),
  `IPS.build({compared: false})`, `PatternCtx.forDetect(..., cold)` (null campaign `new` and
  motif novelty), `target.report(stats, lives, false)` and `runIr({useBaseline: false})`.

| Check | Where | Result |
|---|---|---|
| `split`, `parse`, `parse_search` (72 item lists each, the IPv4-mapped spellings included), `spl` (11 CIDR lists: terms, where, web, census; no IPv6 term) and `keep_row` (29 rows, expanded and zero-padded IPv6 spellings included) equal `vectors.json` `target` | `splunk/ui/test/target.test.mjs` | pass |
| Targeted demo IR, byte-identical report and results: `203.0.113.150`; `203.0.113.0/24` with `--live-window` (a `net:` view kept, `report.target.window` set); `198.51.100.23,192.0.2.150` | `tests/test_js_parity.py::test_targeted_identical[...]` (3) | pass |
| IPv6: the demo IR with `203.0.113.150` rewritten to `2001:db8:5::96`, target `2001:db8:5::/64` | `test_targeted_ipv6_identical` | pass |
| Targeted, no baseline (`splunk/DESIGN.md` 22.12): `ir run --no-baseline --target-ip` against `parity_dump.mjs --no-baseline --target-ip`, canonical sha equal: `203.0.113.150` on the demo IR, and IPv6 (`2001:db8:5::/64` on the rewritten IR); `tune` is `null` on both sides | `test_targeted_no_baseline_identical`, `test_targeted_no_baseline_ipv6_identical` | pass |
| The Threat IPs builder without a baseline (`compared: false`): seen-before fields null, every other field equal to the compared build; `run_case` without `compared` is unchanged (`vectors.json` untouched) | `tests/test_ipstats.py::test_not_compared_without_a_baseline`, `ipstats.test.mjs` | pass |
| Engine-worker `detect({baseline: false})` with no state loaded (the state stays `null`) and with one loaded (`state`, `cfg` and `tuned` keep their identity); the canonical sha equals `manifest.target_report_cold` | `target.test.mjs` | pass |
| Injection attempts (`1.2.3.4" \| delete`, `1.2.3.4 OR *`, newlines, backticks, macros, `TERM(...)`, subsearches, full-width digits) never parse; the SPL builders refuse anything that is not a normalised CIDR | `target.test.mjs` | pass |
| The view filter: the socket IP decides, a forged `clientIp` neither pulls in nor pushes out, a claim is counted (`target_claimed_requests`) | `target.test.mjs` | pass |
| Engine-worker `detect` with `target` on the demo: FULL CHAIN for 203.0.113.150 (`credential_attack/aad_signin/ip`, `foothold/mde_proc/device`, `credential_access/kv/ip`, `privilege/aad_audit/ip`, `cloud_recon/graph/ip`), the same nn score, signals and fingerprint as the full run, and a full detect afterwards still gives the manifest's sha256 (state unchanged) | `target.test.mjs` | pass |

An IPv4-mapped IPv6 address (`::ffff:1.2.3.4`, `::ffff:102:304`, `0:0:0:0:0:ffff:cb00:7196`, or
a range inside `::ffff:0:0/96`) is the error `mapped` in both grammars, so no CIDR the grammar
accepts can fail the SPL builders' check (Python 3.13 would write it with a dotted quad, which
the check refuses). Net keys (`covers_net`) skip this check. Vectors and
`test_mapped_targets_never_reach_the_spl_builders` cover it.

Not covered by a parity test: `webprint detect` on aggregate files (`keep_entity`); the JS engine
reads IR only.

## Threat IPs: `report.ips` and Azure resource ids (2026-12-18)

`report.ips` (`splunk/DESIGN.md` 23, `DESIGN.md` 25) is the per-IP block of the Threat IPs tab;
the Azure resource ids (`DESIGN.md` 25.5) add `resources` to its rows and totals. The JS half
follows `webprint/ipstats.py`, `parser.py` and `aggregate.py`.

* `src/engine/ipstats.js` (new): `windowUnit`, `compareRanges`, `median`, `thinAdd` /
  `thinSorted` (the `ThinIp` tallies), `signinsCapped`, `IpAcc` / `IpFold` (the per-IP
  partials), `knownNets` (built per detect run, never cached: a live pipeline learns and
  evicts profiles between polls), `build` (rows, population totals, series,
  compare, histograms, `other`, resources) and `finish` (verdicts, verdict totals, medians,
  `series.malicious`, `compare.*.malicious`, `attack_types`, `assets`, resource `malicious_ips`,
  `geo`, the final sort; idempotent).
* `src/engine/azres.js` (new): `resourceId` (`parser._resource_id`: the whole id lower-cased,
  its last segment past `RID_MAX` = 512 code points), `lastSegment` (`parser._resource`),
  `parseResourceId` (`parser.parse_resource_id`), `ridKey` (`"<cat>|<id>"`, WAF-only requests
  under `afd`), `resourceEntry` (`ipstats.resource_entry`: type by provider, else by category)
  and `portalUrl` (JS only, for the UI: `https://portal.azure.com/#resource<id>` only for an id
  that is exactly `/subscriptions/<guid>/resourcegroups/<name>/providers/<ns>/<type>/<name>`).
* `parser.js` / `waf.js` / `correlate.js`: `WebRequest.resource_id` and `WafHit.resource_id`
  (appended fields), WAF-only requests take the hit's id. `ir.js` / `records.js`: the IR type
  `rid` (IR 2) reads as text like `lastseg` (IR 1); `IR_MIN` = 1. `ingest/files.js`: IR files of
  versions `IR_MIN`..`IR_VERSION` are read (IR 1 files no longer refused).
* `aggregate.js`: `SessionAgg.first_block`, `ok_after_block`, `forwarded`, `resource_ids`
  (`{"<cat>|<id>": [requests, blocked]}`, `ip:` sessions only, `RID_SESSION_CAP` = 32 keys, the
  rest under `(other)`) after `origins`; `SessionAcc` slots `fb`, `oab`, `fwd`, `nblk`, `addr`,
  `rids`. `sessionize.js`: `Sessionizer(cfg, factory, onDrop)`. `plan.js`: thin tallies per
  REDUCE partition (`purpose: "detect"` only) into `AggRun.thin`, the sign-in tally into
  `AggRun.signins` (capped, `parse_stats.ips_signin_truncated`). `extras.js`:
  `reduceEvents(..., {signins})`. `campaigns.js`: `device` in joined events (not reported).
  `patternrun.js`: `PatternRun.devicesOf`. `pipeline.js`: the fold in the part loop (after the
  block's patterns), `report.ips = build(...)` after the anomaly cut. `analyst.js`:
  `analyseAll` ends with `finish`. `target.js`: `PARTIAL` gains `ips_population`.
* The browser keeps the partials in one `Map` instead of per-partition spills (23.6): the folds
  run in the same `(start, entity)` order and an address's sessions sit in one partition, so the
  sums, the capped sets (the 16 smallest names, `addSmall` = Python's `_add_small`, applied as
  names arrive so a partial stays bounded) and every tie order are the same. Maps an address
  rarely fills start as one shared empty object; `build` keeps no per-address object beyond its
  `[ip, requests]` pair (splunk/PERFORMANCE.md, high-cardinality input).
* `WebRequest.origin_rid` (appended after `resource_id`) and `Patch.origin_rid`: the joined
  backend's `"apim|<id>"` (join 2) or `"app|<id>"` (joins 3 and 5), credited to the front
  request's `ip:` session; an APIM row with `corr == "exact"` is not credited itself
  (`aggregate.js` / `aggregate.py`, DESIGN.md 25.5).
* Thin tallies: `hours` and `days` are `[key, requests]` pairs (`THIN_HOURS_CAP` 64,
  `THIN_DAYS_CAP` 400). Python evicts the largest key at once, JS trims lazily at 4 x the cap
  (flat arrays); a trimmed key is never among the final smallest, so `thinSorted` equals
  `thin_records` counts included (`ipstats.test.mjs`, order-independence test, and the
  `thin_week` vector).
* `assets.app_sites` holds site names: `app` edge hosts go through `siteName` / `site_name`.
* `compareRanges` / `_compare_sides` for a window inside one UTC day: the window's own halves
  (`[0, h)` and `[buckets-h, buckets)`, `h = buckets // 2`), `null` for one bucket (vectors
  `half_day_morning`, `day`).

| Check | Where | Result |
|---|---|---|
| Counters on synthetic requests (block, detection mode, no socket IP, APIM trusted XFF), thin tallies via `onDrop`, the sign-in cap, window units and compare ranges, every 23.4 formula on hand-built aggregates, caps and `other`, thin-only and sign-in-only IPs, a session over midnight, an empty run, targeted `ips_without_web`, `finish` idempotent | `splunk/ui/test/ipstats.test.mjs` | pass |
| Demo IR: the six synthetic attackers and the 23.9 totals | `ipstats.test.mjs` | pass |
| `vectors.json` `ipstats` (detect block and finished block, resources included) | `ipstats.test.mjs` | pass |
| Resource ids: upper/lower case, Log Analytics `_ResourceId`, missing, malformed, extra segments, over `RID_MAX`; entries and types; `resource_ids` counting and its cap; rows, totals, rollups, `finish`; the strict portal link; `vectors.json` `resource_ids` | `splunk/ui/test/azres.test.mjs` | pass |
| IR 1 fixture (`odd.v1.wpir.csv`) parses to the same records as IR 2 but for `resource_id` (its last segment) | `splunk/ui/test/ir.test.mjs` | pass |
| `report.ips` byte-identical on the demo IR (resources included), with the patterns off and in `ip+ua` mode; targeted runs (rows only for the target, `ips_population`, `ips_without_web` null, resources of the target only) | `tests/test_js_parity.py::test_demo_ips_identical`, `test_demo_ips_variant_identical[...]`, `test_targeted_identical[...]` | see the test summary of the run |
| IR 1 (the estate-3 IR with the resourceid slot cut to its last segment) gives the IR 2 report minus resources, in both engines, and the engines agree on it | `tests/test_js_parity.py::test_ir_v1_reads_the_same` | see the test summary of the run |

Notes:

* `ThinIp` carries `active` (the sum of `last - start` of the thin sessions),
  for "Σ_T thin durations" in `active_s`. Thin tallies carry no resource ids: thin requests are
  not in `resources`.
* Edge hosts equal to `(other)` (the capped edge) are not names: they are skipped for
  `assets.afd`, `app_sites`, `apim_apis` and `n_hosts`, as `direct` keys `""`/`(other)` are.
* A `null` subscription or resource group sorts as `""` (Python `x or ""`) in the rollups; the
  JS maps key `null` as `""`, which no parsed part can be (empty segments give `null`).
* Ties in `totals.resources.rows` (the same id under two categories with a known provider) keep
  first-seen order in both engines (stable sorts over address order).

## CISA rule indicators: IR 3, `ioc`, `report.cisa` (2026-12-18)

The vendored CISA Sigma rule 261455 (ARTEX; `DESIGN.md` 26, the ARTEX design 11) is matched
by the browser engine with the same semantics as `webprint/cisa.py`. The compiled table is
`src/engine/generated/cisa_c261455.json` (written by `python -m webprint.rules`; the engine
only reads it). The file is the wp-r18-v1 wrapper of the table (`src/engine/r18.js`, the port
of `compile.r18` / `decode_table`); the engine decodes it once, at the first matcher, into an
object deep-equal (key order included) to Python's `compiled/c261455.TABLE`, and the digest is
of the plaintext (`test/cisa.test.mjs`, `tests/test_rules.py`).

* `src/engine/cisa.js` (new): the `Matcher` (fold, trie gate, token / domain / hash / IP
  boundaries with the percent-escape-aware left edge, field classes T/O/I/S, clauses, the
  priority cap), `cell` / `validate` / `describe` / `meta`, the parser hooks (`recordSlot`,
  `countHits`, `itemIpIds`, `countSlice`, `status`, `suppressMap`, `applySuppress`), the
  engine summaries (`SummaryAcc`, `mergeSummary`, `qualifies`, `catalogueRefs`,
  `Authorizer` / `authorizer`), the per-address tallies (`ipNew`, `ipAdd`, `ipMerge`,
  `ipRow`) and `report.cisa` (`reportBase`, `fillIndicators`, `reportFinal`, `anomalyCisa`,
  `episodeCisa`, `unionCisa`).
* IR 3 (`ir.js`, `records.js`): 30 slots, `IOC_SLOT` = 29 (`f29`). A row's `f29` becomes
  the record key `webprintCisa`; a record that carries the key is validated and never
  matched again (redaction stays: the match ran before it, only ids are stored). The `~end`
  row's `f29` (the table tag, or `off` for the `_nocisa` searches) becomes one
  `{category: "webprint:slice"}` record per complete input (`read_ir(slices=True)`), from
  which the parser counts `cisa_slices_*` and `report.cisa.status` is derived. IR 1 and 2
  files read as before (no key, slice tag `""`: "untagged"). `ingest/splitter.js` keeps the
  sentinel's `f29` (`endTag`) through `runSlice` and `collect`, so the Splunk path emits the
  same slice records as the file path (`engine/index.js` `ingest`).
* Items: `WebRequest`, `WafHit` and `ExtraEvent` gain `ioc` (last field). `correlate.js`
  adds the IP roles (`@a` attributed, `@c` claimed) in `premark`, merges the WAF rows' text
  ids into the request they judged and attributes the Front Door socket IP to a joined APIM
  request. `extras.js`: the keep rule (a cheap reject is overridden as kind `ioc_event` when
  the slot or the IP-set test hits), episode summaries (`EpisodeAcc.cx`, `episode.cisa`).
* Engine: `SessionAgg.cisa` (`aggregate.js`), the `ip:` keep rule under `min_events_ip`
  (`sessionize.js` `cisaKeep`), the signal `cisa_ioc` (`fingerprint.js`), the pattern
  `cisa_artex_ioc` and its PATTERN flag (`patterns.js` summary, `patternrun.js`),
  `campaign.cisa` (`campaigns.js`), baseline exclusion of strong / medium sessions
  (`pipeline.js` `cisaExcluded`, `parse_stats.cisa_excluded`), `anomaly.cisa` with
  `corroborated`, the analyst factors, cap, techniques and actions (`analyst.js`), the
  prompt evidence and context (`prompt.js`), `report.cisa`, and `report.ips` version 2
  (`rows[].cisa`, `totals.cisa`, `caps.cisa`, `other.cisa_ips`, `data.cisa`, `T_CISA` in the
  thin tallies; `ipstats.js`).
* The per-address tallies are plain objects (`{sum, ses, auth, cats, ids}`), as Python's
  dicts, so the thin tallies of the vectors read unchanged.
* Tests: `test/cisa.test.mjs` (the frozen vectors, boundaries, cells, slices, status),
  `test/ir.test.mjs` (IR 3, IR 2 compatibility, the `vectors.json` `cisa` section),
  `test/ingest.test.mjs` (the splitter's `endTag`), `test/target.test.mjs` (the `_nocisa`
  searches), `test/package.test.mjs` (table literals allowed by digest), and in
  `tests/test_js_parity.py` `test_cisa_matcher_identical` (vectors plus 4000 random records)
  and `test_cisa_summaries_identical` (300 random request sequences through every summary
  function). The estate variants compare whole reports, `report.cisa` included.
* Package check: `tools/rules.mjs` `cisaTables` allows the table's IPv4 literals and URL hosts
  only in a text that also carries the table's digest (or its 12-character tag).
* Review fixes (2026-12-18), the same in both engines: the campaign signature's `P` never names
  `cisa_artex_ioc` nor `anom:cisa_ioc` (`sigAttack`, F1); a shared-egress address mentioned in
  text is low, not medium (F2); object / array cells escape U+0008, U+2028 and U+2029 as
  Splunk's `json_extract` does (`splunkJson`, F3); the slot-only IP regex's port is `[0-9]`
  (F5; the old `\p{Nd}` matched Python's Unicode `\d`, not Splunk's); `report.cisa.indicators[]`
  carry `shared_egress`. The scan after a gate hit differs by engine on purpose (Python: per
  first-character groups; JS: the gate as a lookahead) and gives the same ids
  (`test_occurrence_scan_equals_the_per_needle_scan`, `cisa.test.mjs` F4); the vectors gained
  ten cases for F2/F3/F5 (69).

## Asset engagement: `report.assets` (2026-12-19)

`report.assets` (`DESIGN.md` 27, `splunk/DESIGN.md` 25) is ported to `src/engine/assets.js`
with the hooks in `parser.js`, `correlate.js` (and the streaming correlator), `aggregate.js`,
`ipstats.js`, `hash.js`, `plan.js`, `pipeline.js` and `index.js`. Python (`webprint/assets.py`)
is the reference; the JS block is byte-identical after the canonical form.

| Check | Where | Result |
|---|---|---|
| The 22 build vectors (`tests/fixtures/assets_vectors.json`: the design's 15 frozen cases, regenerated with `ip_rows` and the folded `oc`, plus the 7 review regressions of `DESIGN.md` 27.11): canonical block equal to Python's, and again with the fold's address order reversed | `splunk/ui/test/assets.test.mjs` | pass |
| Review regressions (`DESIGN.md` 27.11), both engines: folded-row tiers per key and `oc` pairs (other never negative, the same whichever key sorts first), rule hits dropped by REDUCE's and the cell's label caps in `dropped.rules_over` (order-free), `hosts_more`, `ip_rows`, `resources_over` per key, thin-only blocks in `ips_blocked`; the JOIN vector's front row that a join-3 App Service patch re-joined carries no `origin_rid2` in any plan | `assets.test.mjs`, `tests/test_assets.py` | pass |
| `vectors.json` `"assets"` `"join"`: every correlated row carries the same `[id, category, corr, origin_rid, origin_rid2]` through the reference correlator and the plan at 1 and 4 partitions | `assets.test.mjs` | pass |
| `vectors.json` `"assets"` `"aggregate"`: the 17-slot rid vectors, `edge_rm` and `rid_rules` of the `ip:` aggregates (origin status, the exact-APIM skip, `aio` ids, blocked and authorized strong hits, 32 keys with bit 31, astral order, the rules cap) | `assets.test.mjs` | pass |
| Demo IR: `report.assets` the same at partitions 1, 3 and 8, at most 100 KB, "other" never negative | `assets.test.mjs` | pass |
| `assets_enabled = false` gives `report.assets = null` in both engines | `assets.test.mjs`, `tests/test_assets.py` | pass |
| Targeted 203.0.113.150 on the demo: block equal to `report.target.py.json.gz`, and its cells equal the full run's | `assets.test.mjs`, `tests/test_assets.py` | pass |
| Demo report (with `report.assets`) byte-identical; sha256 `abcefbe0...` in the manifest | `test_demo_report_identical`, `test_demo_digest_matches_manifest` | pass |
| Targeted runs (cidr, ip, two IPs, IPv6) byte-identical | `test_targeted_identical[...]`, `test_targeted_ipv6_identical` | pass |
| Second estate in 9 variants (whole reports, `report.assets` included) and IR 1 against IR 2 | `test_estate3_variant[...]`, `test_ir_v1_reads_the_same` | pass |
| Docker e2e, rungs gpu and js: canonical and targeted reports equal Python's on the same SPL output; the Assets tab's strip, Table cells and exact "other" equal the run's `report.assets` | `splunk/docker/page_e2e.cjs` (`RESULTS.md`) | pass |

* Worker counts: Python's `workers=1` and `workers=N` give the same report (`tests/test_assets.py`,
  demo at 1 and 3). The JS fold has no merge between workers (the pool only scores), so its
  determinism check is the partition and join-shard count (1, 3, 8).
* `origin_rid2` is the last `WebRequest` field (Python index 53). The parallel plan routes the
  second `Patch` (`[group, entity, ts, id]`, a list per REDUCE key); the streaming correlator
  counts `assets_rid2_missed`, the only new stats counter. `assets.build` adds no stats keys.
* JS-only representation (no output change): exact-size KMV, host and bucket arrays per cell, the
  per-address counter entry created on its first non-zero count, a flat thin `T_RID`
  (`thinRidPut`, `thinRidPairs`, checked against `thinRidAdd`).
* Regenerated digests: the demo report (`docs/demo/data`, above), the generated `config.json` /
  `tables.json` (`test_generated_files_current`), `tests/fixtures/ir/vectors.json` and the docker
  e2e references `report_spl_py.json` / `report_target_py.json`. `report.ips` digests change only
  where Front Door traffic reached an App Service site through an exactly joined APIM call: the
  deliberate `DESIGN.md` 25.5 correction (on the demo, 203.0.113.88 now lists orders-api, and
  `resources.total` goes from 4 to 5).

## Splunk context: `report.context` (2026-12-19)

`report.context` and the rows' `ctx` (`DESIGN.md` 28, `splunk/DESIGN.md` 26) are ported to
`src/engine/context.js` (settings, scope, sanitise, `tiParse`, `guard`, `threatList`, `build`,
`annotateRows`, `attach`) and the SPL builders to `src/ingest/context_spl.js`. Python
(`webprint/context.py`, `webprint/context_spl.py`) is the reference. The context vectors
`tests/fixtures/context/vectors.json` (groups `address`, `range`, `sanitise`, `weight`,
`settings` and 15 `cases`) are frozen: sha256
`cf971f45a1214db75a46ff3fc006c09e1912a6169ec992dee2b405311711922f`. They are independent of
the SPL text; the SPL vectors live in `tests/fixtures/ir/vectors.json` (regenerated).

| Check | Where | Result |
|---|---|---|
| Every vector group and the 15 cases: canonical `report.context`, row `ctx` and the fed `threat_ips` list (with its sha256) equal in both engines | `tests/test_context.py`, `splunk/ui/test/context.test.mjs` | pass |
| SPL builders byte-equal per plan (`prefix_search`, `prefix_pipe`, `single`, `noterm`, `raw`), per TI variant (A2, C), field lists of 1, 2 and 6, IPv4 and IPv6, targeted runs; `CTX_SPL_MAX` throws; injection corpus and fuzz: only validated addresses and CIDRs reach SPL | `test_spl_vectors_are_current`, `test_injection_corpus_raises`, `test_fuzz_only_validated_values_reach_spl`, `context_spl.test.mjs` | pass |
| Hand-edited inputs: `validate_input` / `validateInput` rebuild the same input from the keys of design ctx 6.6 (unknown keys and nested row values dropped, non-object rows and non-boolean flags refused, integral floats read as ints, `NaN` refused); a mutation fuzz over the 15 cases (4,200 inputs, 2,375 built) gives byte-identical results; `pre-pass` guard caps equal | `test_validate_input_rebuilds_from_known_keys`, `test_validate_input_feed_flags_and_floats_agree_with_js`, `test_prepass_split_guard_cap_counts_guard_rows_only`, `context_spl.test.mjs` (`ir.vectors()["context"]["validate_input"]`) | pass |
| The generated `webprint_ctx_web_ips` / `webprint_ctx_extra_ips` macros equal `default/macros.conf` | `test_macros_are_webprint_data_only_and_in_sync`, `python -m webprint.ir macros` | pass |
| Only ip_intel feeds WEB-031; notables and risk never change a verdict; owner names never survive import or build; "no access" is never 0 | `test_only_ti_feeds_web031`, `test_owner_names_never_survive_import_or_build`, `test_no_access_is_never_zero`, `context.test.mjs` | pass |
| `ir run --context-input` (Python) and `runIr({contextInput})` (JS, `tools/parity_dump.mjs --context-input`) on the docker estate's fetched input: canonical reports byte-identical (15.8 MB) | `splunk/docker/ctx_e2e.py` (`RESULTS.md`) | pass |
| The browser page's canonical report with context, against Python's run on the page's exported context input | `splunk/docker/ctx_page_e2e.cjs`, `ctx_e2e.py page` (15 820 652 bytes, equal) | pass |
| Notables, risk and threat matches change only `report.context` and the rows' `ctx` (`report.assets` byte-equal with and without them) | `ctx_e2e.py` (UX29) | pass |

* `runIr` gains `contextInput` and `contextAttach` (default true). As in Python's CLI, the fed
  list replaces `cfg.threat_ips` for detection only and the static list is restored before the
  report's config is written; `contextAttach: false` returns the fed report without
  `report.context` (the docker test uses it to compute the scope).
* No new tolerances: the context block holds integers, strings and fixed-format times only.

## Execution metrics: `SessionAgg.xm`, `classification`, `report.classify` (2026-12-24)

Classification stage 3 (`webprint/xmetrics.py`, twin `src/engine/xmetrics.js`). The aggregate
schema is 2: `SessionAgg.xm` holds the bounded per-session accumulator output (rate windows,
gap Welford sums, bursts, concurrency heap, reaction matrix, recovery ring, first limit event);
schema-1 dicts read with `xm` null and give `completeness.missing = ["older_aggregate"]`.
Features gain the C.* metric keys; each anomaly gains `classification` (metrics subset and
telemetry completeness); the report gains `classify.telemetry` from the parse counters `f_*`.
No score, verdict, ranking or campaign changes (only additive keys on the demo).

| Check | Where | Result |
|---|---|---|
| 232 metric streams (about 32 hand-built edge cases and 200 seeded random with random config overrides): `xm`, `metrics`, `aggToDict` v2 round trip, v1 read | `splunk/ui/test/classify.test.mjs` against `generated/xmetric_vectors.json` | pass |
| Route families, completeness and telemetry vectors | `classify.test.mjs` | pass |
| Property loops (500 cases each) against list references, bounded state, schema 1 | `tests/test_xmetrics.py` | pass |
| Demo report byte-identical with the new keys | `test_demo_report_identical`, `test_demo_stage[...]` | pass |

## Execution classifier: `classification.attack/execution/statement`, `results[].cls`, `report.classify.counts` (2026-12-24)

Classification stage 4 (`webprint/classify.py`, twin `src/engine/classify.js`). The rule table
is data: `webprint/classify_rules.py` is exported by jsexport to
`generated/classify_rules.json`, which the JS twin imports, so both engines read the same items,
weights, thresholds and templates. The classifier uses comparisons and integer sums only (no
float arithmetic beyond the `tc` percentage, rounded with `round` / `pyRound`). Every session
gets a packed 32-bit classification in the detect part (`_Live.cls`; attack basis `signals`);
the reported anomalies replace theirs with the analyst-basis classification, and
`report.classify.counts` / `.unknown` / `.telemetry.tc_bands` are tallied over all sessions.
`analyse_all` / `analyseAll` set the final attack tier from the verdict and adjust the counts and
`results[].cls`. In JS the classification blocks are plain objects (not Maps), so the views read
an in-browser run and an imported Python report the same way. No score, verdict, ranking or
campaign changes; the only changed existing field on the demo is `recommended_actions` of the
two vulnerability-scanner sessions (the adaptive-attack action now follows the classification).

| Check | Where | Result |
|---|---|---|
| 111 rule cases (71 hand-built: every label at every confidence, every unknown reason, tc and 1 s caps, claims alone, each AI corroborator, statements; 40 seeded random): classification, packed value, compact cell, counts, attack tiers, LLM clamp | `classify.test.mjs` against `generated/classify_vectors.json` (`rules`) | pass |
| Demo report and targeted report byte-identical with the classification | `test_demo_report_identical`, `test_targeted_identical` | pass |
| Behaviour on demo and stream scenarios, property loops (500 cases each) | `tests/test_classify.py` | pass |

## Cross-session rollups: `campaigns[].classification`, `campaigns[].tooling`, `ips.rows[].classify` (IPS v3), `report.classify.series` (2026-12-24)

Classification stage 5 (`webprint/rollup.py`, twin `src/engine/rollup.js`). A campaign's
classification summarises this run's member sessions (packed `cls`, start, end, entity, network
key, requests, request-sequence digest, first limit time, top host, claim signals) in member
order: execution mix, attack tiers and the strongest outcome (`confirmed` when the kill chain is
confirmed by host telemetry), coordination (networks, repeated sequence share across networks,
the most members at once, rotations: another member starting on the same host within
`rotate_s` = 300 s of a limit, inclusive), and AI tooling joined to the campaign from Defender
process events (`TOOLING_SOURCES = ("mde_proc",)`; a strong campaign join maps to `high`, the
only join that confirms). Claims (user agents, AI wording, prompt text, CISA ua/string/tool
categories) are listed with the claim note and never reach an AI tier. A Threat IPs row's
`classify` summarises the address's sessions: execution mix, attack tiers, accounts targeted
(API keys and users sharing a request address, capped at 64), the most requests started in any
24 h, sessions resuming after `resume_gap` = 86400 s, a schedule period (at least 4 gaps with a
gap CV under 0.1; `sqrt` is the only non-arithmetic step, rounded) and the post-limit mode.
`report.classify.series` counts sessions by start per attack tier x execution primary (4 x 7)
plus requests, at 1 min (last 24 h), 15 min (last 14 days) and 1 day. `analyse_all` /
`analyseAll` move the series cells and the campaign / address tiers of the anomalies whose
classification changed. Campaign ids, membership, scores, verdicts and ranking are unchanged; on
the demo the only changed existing field is `ips.version` (2 -> 3).

| Check | Where | Result |
|---|---|---|
| 19 campaign cases (every primary, rotation inside / at / past the window and on another host, sequence repeats, overlap, conflicting, tooling high / file-only / weak join, suspected members with claims, behaviour-only members), 7 address cases, the series with an analyse_all move, the tooling union and tooling events | `classify.test.mjs` against `generated/classify_vectors.json` (`rollups`) | pass |
| Demo report and targeted report byte-identical with the rollups | `test_demo_report_identical`, `test_targeted_identical`, `engine.test.mjs` | pass |
| Campaign ids, membership and scores unchanged against the committed demo; series sums equal the session matrix; claims never create an AI tier; removing tooling never confirms (property loops) | `tests/test_rollup.py` | pass |

## Per-IP time lapse: `ips.rows[].timeline`, `ips.timeline`, `caps.timeline` (IPS v4, 2026-12-25)

`webprint/ipstats.py` (`session_tally`, `timeline_step`, the `IpAcc` slots `tlg` / `k1` / `tl`,
`_row_timeline`, `_timeline_cap`) and its twin in `src/engine/ipstats.js` (`sessionTally`,
`timelineStep`, `IpAcc.tlAdd` / `tlPut` / `tlRekey` on growable `Int32Array` buffers that start as
the shared empty one, `rowTimeline`, `timelineCap`). The status / WAF split by start bucket is
folded in `IpAcc` at a step derived from the address's own span (1 m / 5 m / 15 m / 1 h / 1 d,
then 1 d x 2^k for at most 400 buckets); every step divides every larger one, so re-keying is
exact and the fold does not depend on the order of `add` / `merge`. An address with one bucket
stores nothing (its tally is `status` + `waf`). The other columns (started, active, anomalous,
requests, max severity, attack tier (signals), execution bits) come from the kept addresses'
lives in `build`; the points cap (40 000) applies in build order after `rows.sort`, and
`finish` never touches a timeline. `IpAcc.to_json` and the `ipstats` partials are unchanged;
the spill tuple appends `(tlg, k1, keys, vals)`, read by length. `MEM.ipTlKey` (144 B) x
`MEM.ipTlShare` (1) per session is in the detect peak of `memmodel.estimate`.

Report shas changed on purpose (`ips.version` 3 -> 4 and the new fields): demo full
`82d8a7fc...` -> `6bbae561...`, targeted `13d4185b...` -> `ad0b392b...`, cold targeted
`a49ba05e...` -> `59553fa0...`; the demo with `report_max_anomalies = 7`
(`engine.test.mjs`) `7f97b9fa...` -> `54022b89...`; T-MEM 100k `c3e88c4c...` -> `8e8fa459...`,
flood `69448a74...` -> `704581dd...`.

| Check | Where | Result |
|---|---|---|
| `timeline_step` on the step boundaries and the 2 / 4 / 8-day folds; each `ipstats` case's per-address fold (`tl_json` / `tlJson`) after `add` in the case's order | `vectors.json` `ipstats_timeline`, `ipstats.test.mjs` | pass |
| `vectors.json` `ipstats` (detect and finished blocks, now with timelines; the `timeline` case: a 20-day, a 450-day, a 1-minute and a one-session address, thin triples and a points cap of 12 that omits one row and keeps a later smaller one) | `test_ipstats.py::test_vectors_are_current`, `ipstats.test.mjs` | pass |
| T-PY-1 to T-PY-8: steps, exact sparse rows, column sums equal the row's status / WAF / non-thin requests, the cap in build order, targeted and not-compared runs, `net:` copies excluded, `IpAcc` totals and partials unchanged, order-freedom over shuffled partitions, merges and spill tuples (old tuples load), `tally_missing == 0` on the demo | `tests/test_ip_timeline.py` | pass |
| Demo report, targeted and cold targeted reports byte-identical with the timelines | `tests/test_js_parity.py`, `tests/test_end_to_end.py` | pass |

## IP allow-list: `report.allowlist` and its marks (2026-12-26)

`webprint/allowlist.py` and its twin `src/engine/allowlist.js` (DESIGN.md section 29): the
parsers of the three file formats (CSV, text, JSON) with the same limits, error codes and
messages, the canonical list, digest, merge diff and export bytes, and the post-analysis pass
`apply` / `finalize` (marks, conflicts, `report.allowlist`). `ipstats.finish` in both engines
leaves suppressed rows out of the verdict totals and rankings only when `report.allowlist` is
present; without it the code path and the bytes are unchanged (demo full `6bbae561...`,
targeted `ad0b392b...`, cold `59553fa0...`). `run.js` takes `allowlist` (as `ir.run(allowlist=)`)
and `tools/parity_dump.mjs` `--allowlist FILE` (as `ir run --allowlist`).

Parity traps handled in both engines: bytes decoded strictly with one BOM removed (the JS
decoder keeps the BOM, `ignoreBOM: true`, so a second BOM behaves the same); lines split on LF
only; ASCII-only case folding and trimming; JSON nesting checked by a scan before parsing (no
`RecursionError` / stack difference), `NaN` refused, `version` the number 1 (not `true`),
duplicate keys keep the last value, keys sorted by code point before they are reported, and
forbidden keys (`__proto__`, `constructor`, `prototype`) refused in Python too; the JSON export
is `JSON.stringify(sortedKeys, null, 1)`, equal to `json.dumps(indent=1, sort_keys=True,
ensure_ascii=False)` for cleaned text.

| Check | Where | Result |
|---|---|---|
| `vectors.json` `allowlist`: 38 parse cases (every error and warning code, bytes, BOMs, bad UTF-8, a lone surrogate), CSV cells, expiry epochs, canonical / digest / export bytes (non-ASCII, U+2028, empty list), merge and replace diffs, `apply` / `finalize` on a hand-built report (threat list, none, empty, a context change then `finalize`, a re-apply without the list, clear, empty list, no window) | `tests/test_allowlist.py::test_vectors_current`, `test/allowlist.test.mjs` | pass |
| Prototype pollution refused, `Object.prototype` untouched; size, line and entry limits | `test/allowlist.test.mjs` | pass |
| The demo with `tests/fixtures/allowlist/demo.csv` (2 rows suppressed, the ARTEX attacker a CISA and kill-chain conflict, 1 expired entry), full and targeted, byte-identical; removing the list gives the manifest sha again | `tests/test_js_parity.py::test_demo_allowlist_identical`, `::test_targeted_allowlist_identical` | pass |
| `webprint detect --allowlist` on the synthetic estate | `tests/test_end_to_end.py::test_allowlist_detect` | pass |

## Classification in the views and the end-to-end check (2026-12-24)

Classification stage 6 adds no engine code: the views read the classification the two engines
already write byte-identically. The page models that derive view data from it are pure and
deterministic (`src/ui/model/report.js` attack/AI columns and the tier / execution filters,
`src/engine/lookup.js` `clsOf` and the lookup `cls` / `statement` columns, `src/ui/model/lookup.js`
`summarise` mix and statement, `src/ui/model/assets.js` `hostClassify`), so an engine run and an
imported Python report show the same numbers.

| Check | Where | Result |
|---|---|---|
| Every Overview matrix cell, used as an Anomalies filter (all sessions), counts exactly that cell; facets, sort keys, the lookup's classification columns, the per-host table and an older report without `classify` | `test/ui.test.mjs` ("two-axis classification in the views' models") | pass |
| Both axes on Overview, Anomalies, Threat IPs, Campaigns, Investigate and Assets in light and dark at 1280, 1440, 1920 and 125% zoom (no overflow, spill, overlap, unnamed control or untitled ellipsis); the page's matrix equals the Python report's; forced colours | `test/browser/classify.spec.cjs` | pass |
| The installed app in Splunk Web: the Overview matrix, unknown share and AI tile equal the report; a matrix cell filters Anomalies; Investigate's statement; the per-host table | `splunk/docker/page_e2e.cjs` (`classifyFlow`) | see `docker/RESULTS.md` |

## Reaction to failures, AI fidelity and High-fidelity IPs (DESIGN.md 30, 2026-12-31)

The JS twin of stage A. `src/engine/route.js` `payloadShape3` (the payload shape `pshape` and
the encoding shape `penc` of a raw query, before redaction; a bounded memo of 4 096 entries,
keyed only by queries of at most 512 code points, and `hash.js` `hash32Raw`, the uncached
hash), `parser.js` / `waf.js` / `correlate.js` (the two new request slots; a query already
redacted upstream gives `[0, 0]` and counts `f_q_preredacted`), `xmetrics.js` (`RAcc`, allocated
on a session's first failure, `xm.react`, XM_VERSION and CLASSIFY_VERSION 2), `react.js` (new:
the three sub-signals, contras, missing-data codes, family and config echo), `classify.js`
(the veto and the ladder: `ai_reaction_mode` "raise" lifts a corroborated `ai_suspected` from
low to medium only, under `max_confidence` and the completeness cap; never a corroborator),
`pipeline.js` / `rollup.js` / `ipstats.js` (`rows[].classify.react`, IPS_VERSION 5,
`report.classify.counts.react`), `aifid.js` and `hifi.js` (new; `allowlist.js` now exports
`intelReasons`, `keyOf` and `cmpKey`, and its conflict rules use `intelReasons` with the same
output), `config.js` `checkReact`.

Parity traps handled: the packed per-session form is up to 62 bits, more than a JS number holds,
so `react.pack` returns two uint32 words `[lo, hi]` (the lives carry `rxl` / `rxh`) and
`generated/react_vectors.json` lists Python's int split the same way (`packs[].words`); the
character-class strings are hashed from UTF-8 with surrogates passed through, as
`hash32_raw` encodes them; the 128 / 512 cuts count code points, not UTF-16 units; `aifid`
texts go through `classify.num`, so `1.0` prints as Python's `1.0`; the High-fidelity CSV and
lookup use CRLF, cells lose control characters and are cut at 512 code points, and the block
list sorts by `allowlist.keyOf`.

Review fixes (same stage): the class strings treat opaque tokens as one class `w` (a whole value
of at least 8 letters, digits and `-._~:`, or a mixed letter-digit run), so a random cache-buster
no longer makes every request a new shape; `rawClass` splits on percent escapes
(`/(%[0-9A-Fa-f]{2})/`, the same pieces as Python's `re.split`) so an escape never joins a run,
and builds the class string without placeholder characters (the bundles stay printable ASCII).
The High-fidelity `web` family also needs `hifi.web_score` (`webScore`, the analyst's
`heuristicRisk` over the anomaly without the excluded signals, the CISA factors and pattern, and
the campaign's kill-chain and success factors) at likely malicious; `generated/react_vectors.json`
(`fuzzer_replay_cachebuster*`, token shape cases) and `hifi_vectors.json`
(`web_verdict_*`) carry the cases.

Memory: `MEM.version` 3 adds `MEM.react` (4 400 B, the open-session worst case; measured 4 218 B
in Node with every ring full, above the design's 1 200 B, which counted the buffers only) charged
`P x MEM.react` in `parts.fixed` (review R14: the batch sessionizer keeps one open session per
partition; `memBase` passes `partitions`), not per session. `runspill.js` SPILL_VERSION 2 (the
lives carry the packed words). The other constants were not re-measured in this stage.

Behaviour-only low (user decision 2026-12-31, DESIGN.md 30.5): `classify.js` `ai_reaction_mode`
is `raise | strict | off` (`config.js` `REACTION_MODES`); in `raise` a fired family alone on an
adaptive session (medium or above, no interactive or mixed veto) gives `ai_suspected` at
`classify_rules.json` `react_alone_max` ("low"), score 0, evidence `{k: "reaction"}`, because
`react_alone_text`, `react.effect` "behaviour_only" (packed effect 3); `strict` is the previous
behaviour. `llmClamp` adds its note for a behaviour-only suspicion too. `react.js`: the first
pause-contrast branch also needs the failure median bin above the success median bin and the
sub-second share gap `react_fast_gap` (0.3), tested in integers as `fast*n - ffast*okN >=
gap*okN*n` so both engines decide the same on the boundary; `think` gains `median_lo_s`,
`median_hi_s` and `fail_fast_share` in Python's key order; `tally` and `rollup.addressReact`
count `behaviour_only`; the config echo lists `react_fast_gap` after `react_ok_fast_share`.
Review fixes: `xmetrics.js` counts reactions to successes only once `rm` exists (a failure was
reacted to), as Python's `self.rm`; `react.js` `slowRank` (pairs failure / slow success, failure
in a higher bin minus lower) gates both contrast branches when the slow successes reach
`react_slow_share` (0.2) of `okN`, as `slowRank >= react_slow_delta * n * slow` (same float order
as Python); the config echo lists `react_slow_share`, `react_slow_delta` after `react_contrast`.
`rollup.campaign` reads each member's `rxl` / `rxh` (members built in `patternrun.js` as in
Python) and keeps the campaign `ai_suspected` at low unless two members are corroborated.
`aifid.js` adds `no_external_corroborator` only with the precondition met, uses
`NO_COR_NO_LABEL` when no behaviour-only label exists, and gives `effect` `behaviour_only` only
without a corroborator. Vectors: `react_vectors.json` (`crawl_then_sleep_1_3`,
`crawl_then_sleep_2_8`, `subresource_crawler`), `classify_vectors.json` rollups (three
behaviour-only campaign cases), `hifi_vectors.json` (`aifid_mixed_corroborated`,
`aifid_rf_no_adaptive`).
`aifid.js`: `EFFECTS`, the `effect` field, `NEXT` k0 / k0_rf / k0_alone built from the rule
table's corroborator texts, and the pause line with the bin median beyond 32 reactions.
Vectors: `react_vectors.json` (`outcome_blind_cadence`), `hifi_vectors.json` (`aifid_k0_alone`),
`classify_vectors.json` (`llm` cases with an `effect`); the demo sha, O6′, the flood and T-MEM
goldens were regenerated, the T-MEM canonical report differing from the previous build only by
the added fields.

Golden changes in this stage: the demo with `report_max_anomalies = 7` (`engine.test.mjs`)
`54022b89...` -> `f6030bcb...` (471 flagged, 464 cut; computed by `webprint.ir.run` with the same
config, and the JS engine gives the same bytes); T-MEM 100k `8e8fa459...` -> `5bb288c1...`, flood
`704581dd...` -> `39ccbcb0...` (the flood equals `webprint.ir.run` on the same IR). Review fixes of
the behaviour-only low (same-phase success reactions, the slow-success contrast, the campaign
roll-up): O6′ `9a892818...` -> `fca4246b...` (equal to `webprint.ir.run`), T-MEM 100k
`1e386f97...` -> `e7784113...`, flood `c147aea3...` -> `01b4f4d8...` (equal to
`webprint.ir.run`); the 100k pre-existing Python/JS difference below is the same set of 325
paths before and after these fixes. The 100k
bench IR (`bench/gen_ir.sh 100000 --split`) has one pre-existing difference, the same before and
after this stage (checked on the parent of stage A): Python flags one more session
(`key:contoso-apim/mobile-app`, an OUTLIER at nn 0.686), so one `related` list differs; the
aggregates of both runs are byte-identical. It is not in the demo and is left for a later fix.

| Check | Where | Result |
|---|---|---|
| 50 reaction streams (`xm.react` and the react block of each), 50 packs (two words and the unpacked dict), 44 payload-shape cases (re-encodings, order, `+` / `%20`, `%25`, bad escapes, non-ASCII, lone surrogates, 32 / 128 / 512 edges, comment markers, path markers, the exemplar classes), the config echo | `test/react.test.mjs` against `generated/react_vectors.json` | pass |
| Execution metrics and rollup vectors with `xm.react` (the stage-A skips removed) | `test/classify.test.mjs` | pass |
| 44 High-fidelity cases: `evaluate` with allow-listed rows hidden and shown, the csv / txt / lookup exports byte for byte, the families and the AI-fidelity reasons of every address | `test/hifi.test.mjs` against `generated/hifi_vectors.json` | pass |
| The demo report, its stages, the targeted and cold targeted runs, IPv6, the estate variants and the allow-list runs byte-identical (the stage-A xfails removed) | `tests/test_js_parity.py` | pass |
| High-fidelity selection, exports and AI-fidelity reasons of the demo report, JS against Python | `tests/test_js_parity.py::test_hifi_exports_identical` | pass |
| `MEM.react` in `parts.fixed`, independent of the session count | `test/memmodel.test.mjs` | pass |

## Tolerances

None in use. `splunk/ui/test/parity_tolerances.json` keeps one reviewed, inactive T1 entry for
`/drift/jsd`. Python takes `np.log2` there and JS takes `Math.log2`, and the sum is rounded to 6
places. No difference has been seen on either estate.

## Changes to Python

* `webprint/jsexport.py` (new, B): writes `splunk/ui/src/engine/generated/`. That covers the
  config defaults with the webprint version, the regex sources, the `LOG1P_QN` and `iv_edges`
  tables, the pattern library, the catalogue, and the test vectors. The vectors now include
  `sums`: builtin `sum`, `math.fsum`, `np.sum` and `np.add.reduceat` for 14 lengths, so the JS
  summation order is tested directly.
* Reaction to failures (DESIGN.md 30, 2026-12-31): new `webprint/react.py`, `aifid.py`,
  `hifi.py`, `rvectors.py` and `hvectors.py` (the vectors); `route.payload_shape3` and
  `sketch.hash32_raw` (uncached); `allowlist.intel_reasons`, `_key` shared with `hifi` (the
  allow-list's own conflict output is unchanged). The reaction matrix and `R_RETRY` are
  unchanged (review R3), and the `params` loop counts new names where it already tests
  membership, with no order change (R12).
* Before that, no existing `webprint/*.py` file was changed. No determinism fix (5.6) was needed. The BLAS
  product in `archetypes._stable_ids` matched an ordered float64 loop on every estate, so the
  JS side uses an ordered loop and Python keeps `@`.

## Python behaviours matched beyond 5.4

These were found while porting. Each one is reproduced and covered by the parity tests.

* numpy's sums. `arr.sum()` and a sum along an axis compute `0.0 + pairwise(all)`.
  `np.add.reduceat` computes `first + pairwise(rest)`. The pairwise sum adds below 8 elements in
  order. Up to 128 elements it uses 8 accumulators, combined as
  `((r0+r1)+(r2+r3))+((r4+r5)+(r6+r7))`, then adds the remainder in order. Above 128 elements it
  splits at `n/2 - (n/2)%8`. `np.add.at` and `np.cumsum` are sequential.
* Python 3.12+ `sum()` of floats is compensated (Neumaier), so it is not a plain loop. The population shares use it.
* Threshold comparisons are done in float32, as NEP 50 promotes them.
* `random.random()` is `(a*2^26+b)/2^53` with `a = genrand>>5` and `b = genrand>>6`.
  `randrange(n)` is `_randbelow(n)`. k-means++ draws through `searchsorted(side="right")` on a
  sequential cumsum.
* The pattern library version is the sha1 of its canonical JSON. Prototype weights are written
  as floats (`2.0`).
* HyperLogLog `rho` is `min(clz32(w)+1, 33-p)`, with `33-p` when `w` is 0.

## Deviations (what the JS engine does not do, or does differently)

* **Execution.** The JS port runs the stage plan in-process. The baseline fingerprint pass uses
  one `ProfileStore`. Spreading the plan over the worker pool is C's executor. The results are
  the same because every merge is order-fixed. This port does not test that.
* **State.** The flow settles state in memory, the equivalent of save then load. There is no
  `state.js` that reads or writes Python's v2 state directory. So the "saved state" row of 5.2
  (`.npy`/`.json`/`.gz` equality) and a cross-engine state import are not covered.
  `graphmodel.js`, `project.js` and `refstore.js` were not written.
* **Learn and append.** `learn` is covered (variant `learn`). `append`
  (`EngineSession.buildBaseline({mode: "append"})` through `extendBaseline`) is wired but has no
  parity test.
* **Results.** `results` is compared inline in the variants where Python returns it. The JSONL
  split above 10 000 sessions is not implemented. Runs are kept in memory.
* **Not ported.** mmdb enrichment (GeoIP/ASN; the IR carries no mmdb), the streaming
  `Correlator`/`Sessionizer` (only the batch path), and the Claude analyst backend (only the
  heuristic analyst).
* **Tables.** `iv_edges` and `LOG1P_QN` come from tables Python generates. `_bucket` uses
  `Math.log2`, which equals CPython's `frexp`-based `log2` on the integer inputs it gets.
* **JSON numbers.** `pyLoads` needs `JSON.parse` with source text access (V8 in Node 22+ and
  current Chrome) to tell `1` from `1.0`.
* **Custom pattern files.** A config with `pattern_file` must carry the parsed definitions in
  `cfg._pattern_defs`, because the browser cannot read a path.
* **Host methods.** `EngineSession` (`engine/index.js`) builds baselines from IR files only, not
  from Splunk search plans. The view methods (overview, anomalies, facets, session, explain,
  patterns, campaigns, graph, vectors) go through D's `ReportModel`.

## Edits outside B's files

* `splunk/ui/src/worker/plugins.js` (C): one line, `import "../engine/index.js";`, which
  registers the engine methods. The file's own comment asks for this.
* `splunk/ui/src/engine/analyst.js` is B's own file. It is listed here because a fix to it
  changed report output: campaign hosts are iterated with `keys(...)`.

## Open item for D (package check)

The engine is now in `engine.host.mjs`, and two of D's package checks
(`test/package.test.mjs`, `tools/check_package.mjs`) fail on data that comes unchanged from
Python:

* **IP literals.** Two config defaults carry public ranges: `DEFAULT_GOOD_BOT_CIDRS`
  (`66.249.64.0/19`, `157.55.39.0/24`, `207.46.13.0/24`, `40.77.167.0/24`; search-engine
  crawlers) and `DEFAULT_AFD_BACKEND` (`147.243.0.0/16`; Azure Front Door's backend range).
  `DESIGN.md` 15.3 allows "CIDR examples in the config defaults reviewed in `APPINSPECT.md`",
  but `tools/rules.mjs` `ALLOWED_IP_RANGES` does not list them yet.
* **Host names.** `schemas.microsoft.com` and `schemas.xmlsoap.org` appear only in the JWT claim
  type URIs that `extras.py` reads (`.../claims/objectidentifier`, `.../claims/upn`). They are
  identifiers, not fetches, like the XML namespaces already in `HARMLESS_HOSTS`.

B did not hide them, for example by splitting strings, because that would defeat the check.
The fix belongs in D's rules and `APPINSPECT.md`. The bundle-ASCII check now passes: the two
control-character key separators are built with `String.fromCodePoint` in `parser.js` and
`aggregate.js`, because esbuild writes `"\u0001"` and `"\x1f"` as raw bytes.

## 0.1.7: Application Gateway, traffic features, payload structure, ARTEX marks, KQL (2027-01-01)

The JS twin of the 0.1.7 engine stages A-D (design 0.1.7 stage E): `parser.js` (the `agw` /
`agwf` normalisers, the `timeStamp` alias, header-name sets and presence bits, App Service cookie
presence, marks taken before redaction), `waf.js` (Application Gateway rule groups and actions,
the R32 block fold), `correlate.js` (the `x:` join, mode precedence, `via_proxy` / `via_agw`),
`sessionize.js`, `route.js` (`payloadShape4` with the exported LOG2 table, `queryPollution`),
`xmetrics.js` (TAcc, SAcc, XM 3), `react.js` (S, the payload slot, the packed `sx`),
`classify.js` (rules 4), `aifid.js`, `extras.js` (marks, AKS and DNS sources), the new
`marks.js`, `artex.js`, `traffic.js` and `kql.js`, `ipstats.js` (IPS 6), `ir.js` / `records.js`
(IR 4 cell types), `memmodel.js` (MEM 4) and `runspill.js` (spill 3). Every regex of the marks
and KQL grammars is Python's source (`generated/tables.json`), translated by `pyre.js`.

| Check | Where | Result |
|---|---|---|
| Marks grammar: gate, SPL gate, scan (43 cases incl. the R15 Unicode traps), web marks, loot names, classes, keep classes, odd prefixes | `splunk/ui/test/v017.test.mjs` against `generated/marks_vectors.json` | pass |
| `MAcc` -> `PartAcc` / `XMarks` -> `artex.build` on hand-made sessions: `report.artex`, `ips.rows[].artex`, `campaigns[].artex` | `v017.test.mjs` (`marks_vectors.json` `build`) | pass |
| KQL validators (R10, R13 cases), `kql_str`, times, ISO parse; five export cases (all, hostile, threats web 7d, names host, no window) byte for byte with their counts | `v017.test.mjs` against `generated/kql_vectors.json` | pass |
| `payload_shape4` (pstat) and `query_pollution` (qpol) on 70 cases; `pack_s` / `unpack_s` on every S state, slot and missing code and on every reaction stream | `v017.test.mjs` against `react_vectors.json` (`shapes4`, `packs_s`) | pass |
| Execution-metric streams with `xm.traffic`, `aggToDict` schema 3 | `classify.test.mjs` | pass |
| AGW scenario (`synth --scenario agw-artex`, projected to IR with its extras): report and tune byte-identical (AGW join, Detection-mode folds, traffic, S, `report.artex`) | `tests/test_js_parity.py::test_agw_scenario_report_identical` | pass |
| KQL file of the AGW scenario report (3 option sets) and of the demo report, `kql.js` on the JS report against `kql.py` on the Python report | `test_agw_scenario_kql_identical[...]`, `test_demo_kql_identical` | pass |
| Demo IR, targeted runs, estate 3 variants, CISA, allow-list: unchanged checks, byte-identical with the 0.1.7 blocks | the checks above | pass |
| The app's KQL download (Threat IPs Export menu, High-fidelity bar, Workers "KQL for these workers") against `webprint kql --report` with the same options (4 option sets; the AGW demo report) | `splunk/ui/test/v017_ui.test.mjs`, browser `workers.spec.cjs`, `traffic.spec.cjs` | pass |
| The second demo report (`docs/demo/data/agw/`, the AGW + ARTEX scenario) run in the browser from the Data tab against `report.py.json.gz` | the parity badge (`demo.js`), `workers.spec.cjs`, `traffic.spec.cjs` | pass |

T-MEM goldens (`test/fixtures/mem_ceiling.json`) were regenerated: the flood case equals
`webprint.ir.run` on the same IR; the 100 000-record bench IR still differs from Python in the
`related` lists and analyst techniques of a few `net:` anomalies. The same difference is there
at 0.1.6 (checked on the 0.1.6 tree with the 0.1.6 bench IR), so it is older than 0.1.7 and is
not a 0.1.7 regression; it is left for a separate fix.

## 0.1.8 stage A: the Splunk job path (2027-01-01)

The fetch changes how rows come from Splunk, never which records the engine gets. File inputs
never touch it, so the demo, the goldens and `test_js_parity` are unchanged by construction.

* **Edge pad (design 4.5, R3).** A Splunk plan now pads only at the edges of each block: the
  events of `[a - pad, b + pad)` are fetched in consecutive, disjoint `_time` slices, each keeping
  the records whose record time is in the block `[a, b)`. The kept set is that of one fetch of
  `[a - pad, b + pad)` with window `[a, b)`. It equals today's per-slice-padded set whenever a
  record lies within the pad of its event's `_time` (the pad is 3600 s; docker step 5e J1 finds
  the two sets equal on the synth week), and is a superset otherwise (records near an internal slice boundary are no
  longer lost). No event is fetched twice, so no record is kept twice.
* **Python `ir fetch`.** Its default is unchanged (slices of `--slice` seconds, each padded). The
  new `--edge-pad` flag (`fetch(edge_pad=True)`) fetches the web IR the browser's way: disjoint
  `_time` slices of `[earliest - pad, latest + pad)`, every file keeping the whole window, so a
  CLI fetch holds the same record set as the browser's job path. The extras keep their per-slice
  pad in both (a record is kept by exactly one slice's window either way).
* **Finalized and truncated jobs (D5, R13, R15).** A job Splunk finalized (disk quota, time limit)
  or one that reached its `max_count` is deleted and its `_time` range halved and run again; its
  rows never reach the engine. Docker Splunk 10.6 shows why no remainder fetch is used: after a
  forced finalize, `cursorTime` reads `1970-01-01T00:00:00` and the kept rows are not a time
  suffix (`splunk/docker/RESULTS.md`, step 5e J3).
* **Rows per completed unit (R14).** A slice's rows go to the engine only after its last page;
  a slice that is retried or re-queued drops what it had delivered, and page resume happens only
  inside one job. Tests: `splunk/ui/test/jobs.test.mjs` (a job lost after 60 % of its pages, 0
  duplicates; truncation; resets; 408s; a 429 storm; ttl expiry), the mock gate
  `tools/bl_parity.mjs` (the canonical report of a baseline built through the faulty job path
  equals the export path's and the file path's), and docker step 5e J1 (the job path's records
  equal the export path's over the synth week, web and extras).

| Check | Where | Result |
|---|---|---|
| Edge-padded slices: disjoint, cover `[a - pad, b + pad)`, a superset of padded slices when the lag exceeds the pad, no duplicates | `splunk/ui/test/jobs.test.mjs` (edge pad), `tests/test_ir.py::test_fetch_edge_pad_disjoint_time_slices_keep_the_whole_window` | pass |
| The job path's records = the export path's (synth week, web and extras, docker Splunk 10.6) | `splunk/docker/jobs_e2e.mjs` J1 | pass |
| Report sha: job path with faults = export path = file path (800 000 events; `splunk/PERFORMANCE.md`) | `splunk/ui/tools/bl_parity.mjs` | pass |

## 0.1.8 stage B: the sampled baseline (2027-01-01)

* `webprint/budget.py` and `splunk/ui/src/engine/sampling.js`: the sampling block (v 1, method
  "tiles", integers only), its check, the `--baseline-sampled` argument, the report line and the
  KQL line; `vectors.json` "sampling" holds the cases both sides pass.
* The SPL window clause: `ir.window_where` / `window_web_search` / `target_web_search(window=)`
  and `spl.js` `windowWhere` / `windowWebSearch` / `targetWebSearch({window})` give the same
  text (`vectors.json` "window_spl"); both take numbers only (a string or a bool is no window).
* State format 3 (a sampled baseline) with its `sampling` block; an exact state stays format 2
  and every exact report is unchanged (the demo data and goldens are byte-identical).
  `report.sampling.baseline` comes from the state, `report.sampling.live` from the live sample.
* Parity: `tests/test_budget.py::test_sampled_baseline_js_parity` runs `ir.run(baseline_window=
  blocks, baseline_sampled=...)` and `parity_dump.mjs --baseline-window --baseline-sampling` on the
  demo IR: the canonical reports and tune outputs are byte-identical.
* The planner (census model, tile ladder, strata, refusals) is JS only (the browser plans Splunk
  windows); Python takes its result as the window and the block.

## 0.1.8 stage C: the state digest, Node = Chromium = Python (2027-01-01)

The 0.1.8 research found different state digests in Node and in the Chromium bench for the
store and the patterns (profiles and stop tokens agreed), for the one-shot and the sliced build.
Diagnosis: **no state content differs**. The research digest was a walk of the live object graph,
and two things in that walk are not content:

* **Class names (H1).** The walk fed `constructor.name` into the hash. esbuild gives a class that
  refers to itself an inner name (`var Grow = class _Grow`, `var PatternState = class
  _PatternState`), so in any bundle the store's `Grow` columns and the pattern state hash
  differently; the minified app bundle renames every class. Reproduced in Node alone: an esbuild
  bundle of `tools/state_digest.mjs` gives the research symptom exactly (store and patterns
  differ, profiles and stop tokens agree), and the same walk without names agrees.
* **`SparseStore.uid`.** A per-realm counter of stores created (the key of `uindex()` caches). It
  depends on how many stores the worker made before (the `auto` rung's init, a second baseline in
  the same page), so the walk's store part differs between two builds in one Node process too.
  Without names and without `uid`/`version` the walk is equal in every case below.

The rung kernels (H2), typed-array capacity (H3), NaN bits (H4), Map order (H5) and the time zone
(H6, H7: Node with `TZ=Asia/Kolkata`, Chromium with `timezoneId: "Asia/Kolkata"`) change nothing.
So the fix is the digest, not the engine: no engine output, state or report changes.

* `splunk/ui/src/engine/statedigest.js` and `webprint/statedigest.py` (test and diagnostics only)
  write one canonical byte stream from the State: profiles sorted by entity with their sets as
  sorted strings, the popularity tables (hash sets per key, overflow, count-min rows), every store
  row in row order (session id, entity, display, kind, start, signals, severity, alive, columns,
  float32 values), the stop tokens, the pattern state (prototypes, archetypes, centres, day-major
  HLLs, motif count-min, campaigns as `campaign_to_dict`, campaign keys and HLLs, extras profile)
  and version / reported_until / sampling. Numbers are f64 (so int and float agree), -0 is 0, NaN
  is the quiet NaN, integer vectors take the width their content needs (not their dtype), sets and
  dict keys are sorted. No constructor name, capacity, cache or identity counter is read. One
  digest per part, one per store row and per sorted profile (by position, never by entity) to
  name the first difference.
* The engine method `stateDigest` returns those digests (hex only) from the worker, with the
  research walk digests on request; `runIr({onState})` and `parity_dump.mjs --state-digest FILE`
  give the same for the `ir.run` flow.
* Checks: `tests/test_js_parity.py::test_state_digest` (JS = Python on the demo and agw IR, every
  part), `tests/test_statedigest.py` (the encoding literals of both sides),
  `test/statedigest.test.mjs` (session flow = `runIr` flow; two builds agree; Node ESM = esbuild
  bundle = `TZ=Asia/Kolkata`; content changes are seen and located) and
  `test/browser/statedigest.spec.cjs` (Chromium on rungs js, single and auto (wasm here), from
  `src/` and from the shipped minified bundle, in UTC and Asia/Kolkata, on the demo, agw and a
  200k-record synthetic IR: every part equal to Node). The walk digest is not a parity tool; the
  canonical digest is the one 0.1.9's sliced baseline ("identical to the one-shot") uses.
* Versions measured: Node 22.23.5 (V8 12.4.254.21) and Chromium 158.0.8127.88 (Playwright 1.63).
  The harness build keeps minified class names: nothing at run time reads `constructor.name`,
  and the canonical digest does not depend on it, so `keepNames` would only make the walk
  closer without making it a content digest (`uid` stays).

## 0.1.8 in the UI and the docs (stages D and E, 2027-01-01)

* What the UI shows about a sampled baseline comes from the same block both engines write:
  the badge and the banner use `fmtBp(fraction_bp)` (rounded down to one decimal, as
  `budget.fmt_bp`), the banner line is `sampledLine` (= `budget.sampled_line`), the export names
  take `.sampled-N.Npct` with the same rounding (`ui/download.js` `exportName`), and the Data card's *Python* disclosure prints
  `sampledArg` (= `budget.sampled_arg`) with the blocks as `--baseline-window`, so the
  commands it shows rebuild the same state and report byte for byte
  (`tests/test_budget.py::test_sampled_baseline_js_parity`, `test/sampled_ui.test.mjs`).
* Stage E changed only the job panel's layout (the ETA leads the rate line) and the count in
  the sampling warning (tiles, as the plan text, not merged blocks): progress text only, no
  engine output. The demo data, goldens and parity outputs are unchanged.

## Compact records (0.1.9 stage A)

The JS shuffle keeps records in typed arrays between MAP and REDUCE (`engine/compact.js`,
PERFORMANCE.md "Compact records and the streamed head slice"). Python is unchanged. JOIN and
REDUCE get the same tuples in the same order as with the object shuffle (strings are compared as
strings; intern ids order nothing), and decoded records have the same keys in the same order, so
every output, the state digests and the vectors are unchanged. `test/compact.test.mjs` runs both
shuffles side by side (`globalThis.WP_COMPACT = 0` is the object shuffle) and compares each take,
the state and the report. The head-of-line slice now streams into MAP with a checkpoint that a
retry undoes, so the records and their order are those of the buffered path.

## The sliced baseline build (0.1.9 stage B)

A Splunk baseline is now built in 6 h UTC cells (`engine/sliced.js`, PERFORMANCE.md "The sliced
baseline build"): each cell is MAPped, JOINed and sessionized on its own, with what may still
change (join groups that may meet a later record, sessions that may still grow) carried into the
next cell, and the partials are merged at the end. The merged run is the one-shot's, aggregate by
aggregate; the state digests and the reports are unchanged. Python builds in one piece, as
before. What this adds to parity:

* **B-JOIN duplicate check (review R4), both engines.** The B join skips a request only when it
  repeats the previous one's id, ts and kind (`correlate.py` `join_b_group`, `correlate.js`
  `BSweep.feed`). Before, the id alone was compared; a repeated id with another time could not
  happen in the demo data, so the regenerated demo, the goldens and the vectors are unchanged.
* **The kept set of a baseline (D1).** A baseline fetch keeps, per cell piece `[p0, p1)`, the
  records of `[p0 - pad, p1 + pad)` whose record time is in `[p0, p1)`, and (D2) the search
  carries the window clause (`window_pushdown_baseline_default = "on"`). A record further than
  the pad from its event's `_time` is kept only if its cell's search reaches it, as with a
  padded slice; 0.1.8's block-wide set is kept with `cells: false` (tests: `jobs.test.mjs` "edge
  pad", rewritten per review R8).
* **Order.** seq breaks ties only between duplicates of one event, so a cell's records may
  arrive in any order (`order_independence.test.mjs`: 20 cuttings and permutations). A race in
  `runPlan`'s reorder buffer that could hand on a finished slice before an earlier one (harmless
  to the one-shot, which sorts) is fixed: a slice counts as open from the moment it is taken to
  the moment it is in the buffer, and the buffer is sorted at each hand-on.

| Check | Where | Result |
|---|---|---|
| Sliced = one-shot: merged run, parse counters, state digest; demo (and its golden tune and detect reports), agw, at 6 h, 1 h and 15 min cells | `splunk/ui/test/sliced.test.mjs` | pass |
| Joins across a line (T within J = max(600, join_ttl + 60); an old front with a pending request; duplicate facts; duplicate rows), sessions across three cells, a never-resyncing entity, an empty cell, a one-cell window, untimed rows, an ip in two groups | `sliced.test.mjs` | pass |
| The join-span guard: a key that recurs after its group closed restarts once with the key sticky; a key that pins the carry falls back to the one-shot (numbers only in the facts) | `sliced.test.mjs`, `sliced_mock.test.mjs` | pass |
| The synth variants (`--vary-days --long-sessions --boundary-joins --gap-days`) at 6 h and 1 h | `sliced.test.mjs` | pass |
| Local time: the same cells and digest with TZ = UTC, America/New_York, Asia/Kolkata, Australia/Lord_Howe | `sliced.test.mjs` | pass |
| The mock Splunk path: the sliced engine build = the one-shot over the same plan, with lost jobs and resets, and with a sampled tile plan | `sliced_mock.test.mjs` | pass |

## The Python sliced baseline twin (0.1.9 stage D)

`webprint/sliced.py` builds a baseline the way the browser does (`engine/sliced.js`): UTC 6 h
cells, each MAPped, T-JOINed with the carry and the join-span guard (sticky restarts, the
one-shot on `join_pinned`), B-JOINed by a resumable sweep (`correlate.py` `JoinBSweep`, the
one-shot's `join_b_group` is its `run`) and sessionized with the session carry, then the
partials finalized in one place (NetGroupFilter, the sort, the projections, the extras). It
reuses the one-shot's functions (`parallel.map_item`, `join_t_group`, `Sessionizer`), so the
merged run is the one-shot's aggregate by aggregate. Keys (`h64`, `partialKey`), seq0, J and the
cell plan are shared vectors (`vectors.json` "sliced", `test/sliced_vectors.test.mjs`).

* `python -m webprint.ir run ... --baseline-days [--cell-s S] [--partials DIR] [--partials-ttl-h H]`
  and `webprint baseline ... --baseline-days` build the baseline in cells; the report and the
  state are those without the flag. `--partials` keeps the cells on disk (own format `WPY1`,
  per-block zlib and sha256; the files hold entity IP addresses, so the directory is never
  under the repository or docs/ by default and `.gitignore` excludes `partials/`, `*.wpy`,
  `*.wpc`): a second run reuses every cell, the next day's window reuses or rebases the stored
  cells and builds the new ones, a stopped run resumes at the first cell not stored (the
  manifest is saved per cell), a corrupt block rebuilds its cell, entries idle 48 h expire.
* **A Python fix found at 1M: the merge of a full profile set.** `ProfileStore.merge` (the
  partitions of a Python baseline into one store) copied a profile's `full` bits before merging
  its sets, so `_merge` skipped every set that had reached `profile_set_cap` and the merged
  profile kept the full bit but none of the set's members. The JS engine builds one store and
  kept them. It shows only where a set reaches the cap (512): on the 1M fixture one shared APIM
  key's `nets` (the profiles digest differed, everything else agreed); the demo, agw and the
  synth cases have no full set, so no golden, vector or demo output changes. Now the members
  are kept (`tests/test_engine.py::test_profile_merge_keeps_the_members_of_a_full_set`).
* **A browser baseline = `ir fetch --cells` + `--baseline-days` (review R26).** `ir fetch
  --cells` fetches each 6 h cell with its own window clause, in the browser's slices, every
  file keeping its cell's window; plain `ir fetch` is unchanged. The Data card's Python
  disclosure of a sampled baseline now prints that form.

| Check | Where | Result |
|---|---|---|
| Python sliced = Python one-shot (merged run, parse counters, state digest) = the browser's sliced build (Node, `tools/sliced_dump.mjs`, state digest): demo and agw at 6 h and 1 h (agw also 15 min); the golden tune and detect reports via `ir run --baseline-days` | `tests/test_sliced.py` | pass |
| The edge cases of `sliced.test.mjs` as IR edits of the demo (joins across a line, R1 to R3, long sessions, a never-resyncing entity, untimed rows, an ip in two groups, max_session 1 h); a sticky restart; the pinned fallback (numbers only); a partial window, a gap, one cell | `tests/test_sliced.py` | pass |
| The synth variants; a DST window with TZ = UTC, America/New_York, Asia/Kolkata, Australia/Lord_Howe | `tests/test_sliced.py` | pass |
| `JoinBSweep` resumed at any cut = `join_b_group`; treecodec round trips | `tests/test_sliced.py` | pass |
| `--partials`: resume after a stop, reuse, a corrupt block, expiry, a rolling window; `ir fetch --cells` slices | `tests/test_sliced.py` | pass |
| The 1M fixture (`synth --scale`, 8 days): Python sliced = one-shot = Node sliced | `tests/test_sliced.py` (slow) | pass |

## 0.1.9 in summary: why the sliced build is exact, and the digest matrix

**The merge argument.** The one-shot's baseline is MAP, then the T and B joins per key, then
REDUCE (the sessionizer per entity, in time order), then the finalize. Each step is local in
time: a join group can only gain a record within J = max(600, join_ttl + 60) s of its newest
item (review R1), a B fact only within its open window and pending request (R2), and a session
only within the idle gap of its last event or below `max_session`. A cell therefore finalizes
exactly the groups, facts and sessions that no later record can reach, and carries the rest
forward with everything they need (their records, their order keys, the sweep's state). The
partials are kept in the one-shot's order (the order-preserving treecodec) and merged partition
by partition in that order, so the finalize sees the same AggRun. Two things would break the
locality: a reference that recurs after its group closed (the join-span guard detects it by the
closed set's hashes and rebuilds from that cell with the key kept open, or builds in one piece)
and an order that depends on arrival (seq orders only duplicates of one event, and the R4
duplicate rule compares id, ts and kind in both engines, so a cell's records may come in any
order). The kept set (D1: per cell piece, the records of the padded range whose record time is in
the piece) is the same set 0.1.8's edge-pad slices kept (docker 5g-1: 0 missing, 0 extra).

**Reuse does not change the result.** A stored cell is used only when its key (versions, result
settings, partitions, J, grid, pad, sources, the macros digest, its bounds and pieces), its census
signature and its carry in all match; a rebase changes only what the heads need and is checked by
the carry's sha256; anything else is a miss and the cell is fetched again. Every resume and reuse
test compares its state digest with a build without a store.

**Order independence.** `order_independence.test.mjs`: 20 cuttings of the window into slices and
permutations of the records within a cell (14 on the agw demo, 3 on the demo, 3 on a mock week
whose template rows repeat ids and references): one state digest.

| Case | Node (JS) | Chromium (JS) | Python | Where |
|---|---|---|---|---|
| demo with extras, 6 h / 1 h / 15 min cells, with the golden tune and detect reports | = one-shot | | = one-shot = Node | `sliced.test.mjs`, `test_sliced.py` |
| agw demo, 6 h / 1 h / 15 min | = | | = = Node | same |
| the 1M fixture (Python) / the 1M mock week (JS) | = (`bl_sliced.mjs`, stored, memory store, resumed, reused) | = Node's digest (`bl_chromium.cjs`) | = one-shot = Node (slow test) | PERFORMANCE.md |
| non-identical days, long sessions, joins across the lines, gap days (synth flags) | = | | = | `sliced.test.mjs`, `test_sliced.py` |
| a DST change; TZ = UTC, New York, Kolkata, Lord Howe | = | | = | same; docker 5g-4 (users in Kolkata and New York: the same census, cells and plan key) |
| missing days, a partial window, one cell, an empty cell | = | | = | same |
| sessions across three cells, a never-resyncing entity, joins across a line (R1-R3), an ip in two groups, untimed rows | = | | = | same |
| the join-span guard (restart, one-shot fallback) | = | | = | same |
| stored cells: resume after a stop or a reload, the same window again, the next day, late data, a corrupt block | = | = (resume after a reload = a full build) | = (`--partials`) | `cache.test.mjs`, `partials.test.mjs`, `sliced.spec.cjs`, `test_sliced.py`, docker 5g-3 and 5g-5 |
| compact records: every existing output | unchanged | unchanged | n/a | `compact.test.mjs`; `docs/demo/data` regenerates byte-identical |

The browser's stored cells (`.wpp`/`.wpk`) and Python's (`.wpy`/`.wpc`) are separate formats;
only the states are compared. The exact outputs, the state format (2 exact, 3 sampled) and the
report format did not change in 0.1.9.

## How to re-run

```
python -m webprint.jsexport                      # regenerate splunk/ui/src/engine/generated
pytest tests/test_js_parity.py -q                # Python against JS (needs node >= 22)
pytest tests/test_js_parity.py -q -k targeted     # the targeted runs only
pytest tests/test_js_parity.py -q -k cisa         # the CISA matcher and summaries only
node tools/parity_dump.mjs --dir ../../docs/demo/data --out OUT --target-ip 203.0.113.150 \
     [--live-window 1797206400,1797292800]       # one targeted run (cd splunk/ui first)
cd splunk/ui && node --test test/py.test.mjs test/engine.test.mjs
node tools/parity_dump.mjs --dir ../../docs/demo/data --out OUT --stages   # stage dumps
node tools/state_digest.mjs --dir ../../docs/demo/data   # the canonical state digests (Node)
pytest tests/test_js_parity.py -q -k state_digest        # the state itself, JS against Python
pytest tests/test_budget.py -q                           # the sampling block and the sampled baseline
pytest tests/test_sliced.py -q                           # the Python sliced twin against the one-shot and Node
```
