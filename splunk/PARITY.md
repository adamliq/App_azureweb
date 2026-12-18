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

`pytest tests/test_js_parity.py`: 17 passed, about 150 s. Node needs version 22 or later;
without it the parity tests skip. On the demo, the JS flow takes about 11 s and Python takes
about 23 s.

The canonical report sha256 of the demo is
`ce86b5be3d760634391e2466cd9f5d21f3db8eab7eac6cad2136a013fc342d86`, the value in the demo
manifest.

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

| Check | Where | Result |
|---|---|---|
| `split`, `parse`, `parse_search` (72 item lists each, the IPv4-mapped spellings included), `spl` (11 CIDR lists: terms, where, web, census; no IPv6 term) and `keep_row` (29 rows, expanded and zero-padded IPv6 spellings included) equal `vectors.json` `target` | `splunk/ui/test/target.test.mjs` | pass |
| Targeted demo IR, byte-identical report and results: `203.0.113.150`; `203.0.113.0/24` with `--live-window` (a `net:` view kept, `report.target.window` set); `198.51.100.23,192.0.2.150` | `tests/test_js_parity.py::test_targeted_identical[...]` (3) | pass |
| IPv6: the demo IR with `203.0.113.150` rewritten to `2001:db8:5::96`, target `2001:db8:5::/64` | `test_targeted_ipv6_identical` | pass |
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
* No existing `webprint/*.py` file was changed. No determinism fix (5.6) was needed. The BLAS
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

## How to re-run

```
python -m webprint.jsexport                      # regenerate splunk/ui/src/engine/generated
pytest tests/test_js_parity.py -q                # Python against JS (needs node >= 22)
pytest tests/test_js_parity.py -q -k targeted     # the targeted runs only
node tools/parity_dump.mjs --dir ../../docs/demo/data --out OUT --target-ip 203.0.113.150 \
     [--live-window 1797206400,1797292800]       # one targeted run (cd splunk/ui first)
cd splunk/ui && node --test test/py.test.mjs test/engine.test.mjs
node tools/parity_dump.mjs --dir ../../docs/demo/data --out OUT --stages   # stage dumps
```
