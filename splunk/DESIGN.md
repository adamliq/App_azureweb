# webprint for Splunk Cloud: design

This document designs **webprint**, the browser-first Splunk Cloud app (Splunk app id
`webprint`) for the webprint engine in `../webprint/`. Like the Python engine's `DESIGN.md`, it is
the contract between the modules. Every object that crosses a module boundary is defined here,
so four builders can work in parallel (section 21 has the assignments). Where this document and
the code disagree, fix one of them; do not let them drift.

The Python engine stays authoritative. The browser engine is a port that must give **the same
answer on the same input** (section 5). Where the browser cannot do something the Python engine
does, this document says so (section 20).

Contents:

1. Decisions
2. Architecture
3. The split between SPL and the browser
4. The intermediate representation (IR)
5. Parity contract and the Python entry point (`webprint/ir.py`)
6. SPL: macros and searches
7. Ingest: from Splunk (or a file) into the engine
8. The browser engine: process model and the plan
9. JS module layout
10. Compute ladder: capability detection, benchmark, kernels
11. Storage: OPFS, IndexedDB, checkpoints, sleeping tabs
12. Engine RPC surface (page ↔ engine worker)
13. UI views
14. Splunk app layout
15. Build, packaging, `check_package` and the AppInspect gate
16. Test plan
17. Docker Splunk HTTPS end-to-end test
18. Performance targets and the benchmark harness
19. GitHub Pages demo
20. Security, privacy and known gaps
21. Build order and file ownership (assignments A to D)
22. IP search and single-IP targeting

---

## 1. Decisions

| # | Decision | Why |
|---|---|---|
| D1 | Target **Splunk Cloud** (Splunk Web on HTTPS, so the page is a secure context). The app needs no server-side configuration and ships no `web.conf`, `server.conf`, `inputs.conf`, `commands.conf`, `restmap.conf` or Python. | Orchestrator decision 1 and 7. HTTPS unlocks WebGPU, OPFS, Web Locks, `navigator.storage` and Storage Buckets. |
| D2 | **Browser-first**, like fortiprint's `splunk_app`: one SPL search pulls compact rows, and everything else runs in the browser in the app's own workers. | Orchestrator decision 3. Splunk Cloud does not let customers run custom search commands with NumPy, so entraprint's server-side design does not port. |
| D3 | **SPL projects; the browser sessionises.** SPL turns each Event Hub record into one compact, positional **IR row**: the exact fields the Python parser reads, and nothing else. The browser parses, joins, sessionises and aggregates those rows. SPL does not sessionise. Section 3 justifies this. | It is the only split that gives exact parity with the Python engine, keeps the pattern layers (motifs, step symbols, stages, mutations) and still cuts the transfer volume 5 to 8 times. |
| D4 | The parity seam is the **IR row**. A new Python entry point, `webprint/ir.py`, turns IR rows back into flat diagnostic records and runs the unchanged Python engine on them. The JS engine reads the same rows. Both must produce the same report, results and state (section 5). | One definition of the input for both engines; the Python engine's code is untouched. |
| D5 | The browser runs **the Python batch plan** (MAP → JOIN → REDUCE → PARENT → FPRINT → EMBED → STORE → DETECT → PATTERNS → TRIAGE, `DESIGN.md` section 2.3) with workers as the pool and OPFS as the spill directory. The fixed shard and partition counts (64/64) are kept. | Python already proves that this plan gives the same bytes for any worker count, and that it bounds memory. Porting the plan rather than inventing one inherits both properties. |
| D6 | **Compute ladder** chosen at start-up by capability detection plus a measured micro-benchmark: WebGPU (exact by CPU re-score) → WASM SIMD worker pool → JS typed-array worker pool → single worker → page thread. **Every rung returns exactly the same numbers.** | Orchestrator decision 4; Edge research (`edge.md`). Exactness is part of the contract, so a rung is only a speed choice. |
| D7 | Browser state uses **the Python state layout** (`CURRENT`, `vNNNN/`, `.npy` arrays, gzip JSONL). It lives in OPFS (IndexedDB fallback). It can be exported as a tar that `webprint` loads, and a Python-built state can be imported. | Parity can then compare state, not only reports. A very large baseline can be built offline with the multi-process Python engine and imported (section 3.5). |
| D8 | Large windows are pulled in **time slices** (default one hour, sized from a census). Each slice is a checkpoint. A baseline larger than the row budget is built from a **sampled window plan** (whole time blocks, never sampled events) and grown with `learn`. | Bounded memory and transfer; sessions stay whole inside a block, so parity is unaffected. |
| D9 | One page bundle serves Splunk, the GitHub Pages demo and the local test harness; only the **source** differs (Splunk REST, static IR files, uploaded files). | The demo then runs the real engine, and the tests drive the same code. |
| D10 | AppInspect `cloud` and `private_victoria` tags are a **hard release gate**: 0 error, 0 failure, 0 future_failure; every warning fixed or justified in `splunk/APPINSPECT.md`. | Orchestrator decision 7. |
| D11 | Never ship `eval`, `new Function`, string timers, `blob:`/`data:` scripts, remote `import()`, or external URLs. Workers start only from the app's own `engine.worker.mjs`. The WASM module is embedded as base64 inside `engine.host.mjs` and compiled at run time. | Splunk Cloud vetting, fortiprint's `check_package` rules, and strict-CSP proxies. |
| D12 | The LLM analyst does not run in the browser (it would be an external call). The heuristic analyst runs in the browser, with parity. The page offers "Copy LLM prompt". | No external network calls from the app. |

---

## 2. Architecture

```
 Splunk Cloud (HTTPS)                         Browser tab (Microsoft Edge / Chromium)
 ───────────────────────                      ─────────────────────────────────────────────────────
 index=<webprint_index>                        page thread: Preact UI (webprint.js, IIFE)
 sourcetype=mscs:azure:eventhub                  │ EngineClient (RPC, transferables)
   │                                             ▼
   │ `webprint_ir_web` / `webprint_ir_extras`   engine worker  (engine.worker.mjs, name "engine")
   │  projection: one positional row per         │ EngineHost: jobs, checkpoints, state, RPC
   │  record; nothing aggregated                 │ Ingest: fetch(export) → byte chunks at row ends
   ▼                                             │ Executor: the Python plan over the pool
 /servicesNS/.../search/v2/jobs/export            ├──► pool workers (same .mjs, names "pool-0".."pool-7")
  (through Splunk Web's /splunkd/__raw proxy,    │      MAP / JOIN / REDUCE / FPRINT / EMBED tasks,
   CSRF header, session cookie)                  │      vector shards (WASM or JS kernels)
   CSV stream, time-sliced ─────────────────────►│ WebGPU device (scoring, top-k, links; CPU re-score)
                                                 │ OPFS (sync access handles in workers) / IndexedDB
                                                 └──► render worker (name "render"): OffscreenCanvas
                                                        WebGL2 scatter for the archetype / embedding map
```

Three hosts run the same bundle:

* **Splunk**: `default/data/ui/views/webprint.xml` with `template="pages/splunk_ui_app.html"` loads
  `appserver/static/pages/webprint.js`, which starts `engine.worker.mjs`. A classic Simple XML
  view with `classic_boot.js` is the fallback (as in fortiprint).
* **GitHub Pages demo** (`docs/demo/`): the same `webprint.js` with `window.WEBPRINT_SOURCE =
  "demo"`; the engine reads static IR files (section 19).
* **Local harness** (`splunk/ui/test/browser/harness.html`, served from `http://localhost`, which
  is a secure context): used by the Playwright tests and the benchmark.

---

## 3. The split between SPL and the browser

### 3.1 What SPL computes

1. **Selection.** `` `webprint_base` `` (index and sourcetype macros) plus a raw-term prefilter on the
   category names, so the indexers skip unrelated Event Hub traffic through their bloom filters.
2. **Record extraction.** The three shapes in which Event Hub data reaches the index become one
   record per row (section 6.2): one record per event (as entraprint's harness and HEC loads
   write it), a record under `body` (the Microsoft Cloud Services add-on's split records), and a
   whole message `{"records": [...]}` (possibly under `body`) that is expanded with `mvexpand`.
3. **Projection.** Per category, exactly the fields `parser._FIELDS` lists (and, for the extra
   sources, the fields `extras.parse_extra` reads), in that order, as positional columns
   `f00..f27`. Cookies, bodies and every header other than User-Agent, X-Forwarded-For and
   X-Azure-Ref never leave Splunk, because they are never projected.
4. **Category code.** `cat` is `afd`, `waf`, `apim`, `app`, or an extra-source code.
5. **Census and skew** (small searches): rows per hour for slice planning, and the lag between
   `_time` and the record's `time`, to pad the slices.

### 3.2 What the browser computes

Everything else, as the Python engine does it: parse and redact, route templates and
classification, WAF verdicts, the joins (`trackingReference`, `X-Azure-Ref`, the App Service
heuristics), de-duplication, enrichment from threat-intel CIDRs, views and sessions, `SessionAcc`
and `MotifAcc`, the cross-session marks, profiles and popularity, fingerprints and tokens, the
stop-list, embedding, the vector store, OUTLIER and CLUSTER, `tune`, the pattern library,
archetypes, motifs, campaigns, the extra-source episodes and the kill chain, the heuristic
analyst, the report, and the UI projections (PCA/UMAP, graph).

### 3.3 Why SPL does not sessionise (and fortiprint's SPL did)

fortiprint's SPL builds per-session edges because its IR is tiny (a dozen counters per edge). The
webprint `SessionAgg` has about 100 fields, and many of them need the ordered request sequence:

* `MotifAcc`: step symbols with a precedence table, Space-Saving motif counters, gap histograms
  with custom bucket edges, the periodic-interval histogram, retry and mutation tracking, attack
  stages, upload and shell-call steps;
* route templating (ordered segment rules), payload, ASP.NET and sensitive-route regex tables,
  the WAF rule-name parser and verdict precedence, redaction;
* the joins, which have TTL windows, rank ordering, patches and copies;
* `drop_benign_nets`, `mark_distributed`, `mark_waf_then_success`.

Rewriting these in SPL would give a second, approximate engine with no parity: `streamstats`
cannot express Space-Saving or the step-symbol state machine, `stats list()` stops at 100 values,
and SPL regex semantics differ from Python's. The pattern layers (the user's requirement) would
lose their inputs.

Projection alone still makes the transfer small. A raw record is about 1.1 KB (docs/PERFORMANCE.md
section 1); its IR row is about 150 to 220 bytes of CSV (no key names, positional, empty cells
cost one comma). Gzip on the wire, where Splunk offers it, divides that again by 5 to 10.

### 3.4 How the browser copes with large data

| Problem | Answer |
|---|---|
| A live window of millions of requests | Time slices streamed one after another; rows are parsed in pool workers as they arrive and never kept as objects; MAP output spills to OPFS as sorted runs (section 8). Memory is bounded by the spill budget, not by the window. |
| A long baseline (weeks at 100M records a day) | A **sampled window plan** (section 7.4): whole blocks of 6 to 24 h, spread over weekdays and hours, chosen deterministically to fit a row budget (default 1M rows since the browser measurements of PERFORMANCE.md; 20M was the original figure), then grown by `detect --learn` runs. Sessions stay whole inside a block, so the Python engine on the same IR gives the same result. |
| Still too large | Build the baseline offline with the Python engine (`python -m webprint.ir fetch` pulls the same IR through the REST API; `webprint baseline` runs it on all cores) and **import the state** into the browser (D7). The browser then runs live detection only. |
| Detection cost (live × baseline) | Exact sparse scoring on the best rung: WebGPU for batch scoring, the WASM/JS worker pool otherwise; identical vectors collapsed; the learned stop-list keeps posting lists short. |
| Tab sleeping or discarded mid-job | Every stage writes its output to OPFS and records it in `job.json`; a reload resumes from the last completed step (section 11.5). |

### 3.5 What SPL could do later (not in this version)

* A scheduled search (disabled by default) that writes the IR rows of each hour into a summary
  index with `collect`, so repeated pulls skip the JSON extraction. It changes speed only; the
  rows are the same.
* Overview-at-scale panels (requests per hour per category, top WAF rules) as plain `stats`
  searches; they are context, not engine input.

---

## 4. The intermediate representation (IR)

### 4.1 Web rows (`IR_VERSION = 1`)

One CSV row per diagnostic record of a web category. Columns, in this order:

```
cat,f00,f01,...,f27
```

* `cat` is `afd` | `waf` | `apim` | `app`.
* `fNN` holds field number NN of that category, in the order of `parser._FIELDS[cat]` (copied into
  `ir.WEB_FIELDS`; a test asserts the two are equal, so a parser change that adds a field fails
  the test until the IR is versioned). Unused trailing columns are empty.

| slot | afd | waf | apim | app |
|---|---|---|---|---|
| f00 | time | time | time | time |
| f01 | resourceid | resourceid | resourceid | resourceid |
| f02 | trackingreference | trackingreference | method | cip |
| f03 | httpmethod | clientip | url | cshost |
| f04 | httpversion | socketip | responsecode | csmethod |
| f05 | requesturi | requesturi | backendresponsecode | csuristem |
| f06 | hostname | host | requestsize | csuriquery |
| f07 | requestbytes | policy | responsesize | scstatus |
| f08 | responsebytes | policymode | durationms | scsubstatus |
| f09 | useragent | rulename | totaltime | timetaken |
| f10 | clientip | action | apiid | csbytes |
| f11 | socketip | details **(json)** | operationid | scbytes |
| f12 | timetaken | | apimsubscriptionid | useragent |
| f13 | securityprotocol | | productid | referer |
| f14 | sslja4 | | userid | csusername |
| f15 | sni | | backendurl | result |
| f16 | httpstatuscode | | cache | computername |
| f17 | httpstatusdetails | | clienttlsversion | |
| f18 | pop | | clientprotocol | |
| f19 | cachestatus | | calleripaddress | |
| f20 | errorinfo | | requestheaders **(json)** | |
| f21 | result | | lasterror **(json)** | |
| f22 | originurl | | lasterrorreason | |
| f23 | originname | | lasterrorsource | |
| f24 | backendhostname | | correlationid | |
| f25 | referer | | | |
| f26 | referrer | | | |
| f27 | isreceivedfromclient **(bool)** | | | |

**Cell rules** (the same in SPL, `ir.py` and `ir.js`):

* A cell holds the field's value as text: strings verbatim (JSON-unescaped), numbers as the JSON
  number text, booleans as `true`/`false`, objects and arrays as compact JSON text.
* An **empty cell means the field is absent**. A JSON `null` and an empty string are also written
  as empty cells. (If the fidelity test of section 16.2 ever shows that the parser treats `""`
  differently from a missing key for some field, that slot gains the marker `\u0000` for "empty
  string", and `IR_VERSION` becomes 2.)
* Typed slots: **(json)** cells are parsed with `json.loads` / `JSON.parse` back into the dict
  or list the parser expects; **(bool)** cells become `True`/`False`. Every other cell stays a
  string; the parser already coerces strings (`_int`, `_float`, `num`).
* The value of a field is looked up in the record's `properties` first and then at the top level,
  under each spelling in `ir.WEB_PATHS[cat][field]` (camelCase as Azure diagnostic settings
  write it, PascalCase as the Log Analytics shape of APIM writes it, and any spelling seen in the
  fixtures). This mirrors `parser._read`, except that SPL is case-sensitive, so the spellings are
  listed. A spelling outside the list arrives empty; the Data view's fill-rate table (section
  13.6) makes that visible.
* `properties` given as a JSON **string** is read the same way (`json_extract` of a string that
  holds JSON works on the string; `ir.py` parses it).

### 4.2 Extra-source rows

The same layout with its own codes, `cat` in `mde_proc` | `kv` | `aad_audit` | `aad_signin` |
`graph`, and its own slot table `ir.EXTRA_FIELDS[source]`, at most 16 slots: exactly the keys
`extras.parse_extra` reads for that source (DESIGN.md section 13.9), nested objects
(`identity`, `initiatedBy`, `targetResources`) as **(json)** slots. Builder A derives the table
from `extras.py`; the fidelity test (section 16.2) proves it complete.

SPL keeps the cheap rejects of section 13.9 that cannot change a result and that SPL can test
exactly by string equality (`operationName` in `KV_READ_OPS`; the audit activity in
`APP_CRED_OPS ∪ PRIV_OPS`; a Key Vault `resourceId` containing `/VAULTS/`). Rows it drops are
counted by category in the census (section 6.4), and `ir.py` adds those counts to `parse_stats`
under the same keys the parser uses, so both engines report the same `extras_rejected_*`
counters.

### 4.3 Order, duplicates and windows

* Row order does not matter. The Python plan sorts every item by `(key, ts, id, seq)` before any
  order-dependent step, and `seq` only decides which of two **identical** redelivered items is
  kept (`DESIGN.md` section 2.3.3). Both engines number rows in the order they read them.
* Redelivered Event Hub messages produce identical rows; both engines drop them exactly as the
  Python engine does. SPL does not de-duplicate.
* A **window** `[start, end)` is applied to the record time (`f00` parsed with `parse_time`): rows
  outside it are dropped before MAP, by `ir.py` and by `ir.js` alike. Rows whose time does not
  parse are kept (the parser counts them as `bad_time`). Searches fetch `_time` padded by the
  measured lag (section 6.4), so the record-time window is complete.

### 4.4 Files

* **Splunk stream**: CSV as `search/v2/jobs/export?output_mode=csv` writes it: a header line,
  RFC 4180 quoting, `\n` line ends (also accept `\r\n`), UTF-8.
* **IR file** (`*.wpir.csv` or `*.wpir.csv.gz`, used by tests, the demo, imports and exports): the
  same CSV. It may start with comment lines `#wp {json}` holding `{"ir": 1, "kind": "web"|"extras",
  "window": [start, end], "search": "...", "fetched": "<ISO>"}`; readers ignore comment lines
  other than the first. Several files are one input.
* **Census file** (`*.wpcensus.json`): `{"ir": 1, "rows": {cat: n}, "dropped": {stats_key: n}}`.

### 4.5 Sizes (to verify in section 18)

| Category | Raw record | IR row (CSV) |
|---|---|---|
| afd | 1.0 to 1.5 KB | 170 to 240 B |
| waf | 0.8 to 3 KB | 150 to 600 B (details) |
| apim | 1.5 to 5 KB | 200 to 400 B |
| app | 0.8 to 1.2 KB | 120 to 180 B |

### 4.6 As built (builder A): corrections to 4.1 to 4.5

`webprint/ir.py` and the generated `ir_schema.json` are the reference; where the text above
differs, they win.

* **29 slots**, `f00..f28`: afd gained `sport` and `webprintquerydigest` with `parser._FIELDS`.
  The header is `cat,f00,...,f28`.
* **Case-insensitive lookup in SPL** instead of spelling lists: `json_keys` + `mvmap(lower)` +
  `mvfind("^name$")` finds the key in `properties`, then at the top level, as `parser._read`
  does; Log Analytics aliases (`f_s`/`f_d`/`f_b`/`f_g` suffixes, `TimeGenerated`, `_ResourceId`)
  are the fallback. There is no `WEB_PATHS` table.
* **Reduced typed slots** keep only what the parser reads: `lastseg` (the last segment of a web
  `resourceId`), `matches` (WAF `details.matches`, decoded as `{"matches": v}`), `headers`
  (APIM request headers as `[[name, value]]`, only `user-agent`, `x-forwarded-for`, `x-azure-ref`
  and `referer`; the first spelling of a name wins), `lasterror` (`{"reason", "source"}`),
  `targets` (the first four Entra audit targets as they are), `json`, `bool`.
* **Cells as Splunk's `json_extract` writes them**: booleans `True`/`False`; integral numbers
  without a fraction (`2.0` → `2`); large and small numbers without an exponent (`1e21` →
  `1000000000000000000000`, `1e-7` → `0.0000001`). `ir.cell` reproduces this, so rows from SPL
  and from `ir.project_record` are equal as text, except that JSON cells are compared after
  `canonical`.
* **Extras use the same 29-slot width**: `f00..f07` are always the eight time candidates of
  `extras._time`; the source's keys follow (not "at most 16").
* **`~drop` rows** replace the census counts of SPL's extra-source prefilters: a row `~drop` with
  `f08` = source and `f09` = the parser counter; `ir.row_to_record` turns it into a stub record
  the parser rejects with the same counter. No `*.wpcensus.json` file exists.
* **Record shapes** handled by `webprint_records`: `body`/`records`/`Records`/`value` arrays and
  bare-array bodies. NDJSON bodies and arrays of bodies inside one event are not.
* **Known differences** (`ir.KNOWN_DIFFERENCES`, tested): records of categories outside the IR
  never reach it, so `parse_stats.records` and `skipped_category` are lower by the same count than
  on the raw files, and `string_properties` is never counted (the IR has no `properties`
  object); everything else is equal byte for byte. Outside the tests: pathological falsy-versus-null values and integral floats used as hash keys can differ;
  events holding lone UTF-16 surrogates are dropped by Splunk (a gap: the Python IR files keep
  them with `surrogatepass`, JS decodes them to U+FFFD).
* **Sizes** measured on the docker run (section 17): 414 B a row (baseline) and 437 B (live day)
  after the `lastseg` reduction, not 150 to 220 B. splunkd gzips the export when asked (about
  8x on the wire).
* **Census**: the macro body has no leading pipe (`tstats ...`); searches call it as
  ``| `webprint_census` | eval t=_time | fields t count``, so the REST layer does not prefix
  `search`.

---

## 5. Parity contract and the Python entry point

### 5.1 `webprint/ir.py` (new file; builder A)

Pure additions; it imports the engine and changes none of its modules.

```python
IR_VERSION = 1
WEB_CATS = ("afd", "waf", "apim", "app")
WEB_FIELDS: dict[str, tuple[str, ...]]        # == parser._FIELDS (asserted by a test)
WEB_PATHS: dict[str, dict[str, tuple[str, ...]]]   # spellings tried, properties then top level
WEB_TYPES: dict[str, dict[str, str]]          # "json" | "bool" for typed slots
EXTRA_FIELDS, EXTRA_PATHS, EXTRA_TYPES        # the same for the extra sources (section 4.2)
EXTRA_PREFILTER: dict[str, ...]               # SPL-side rejects and the stats key they count under

def project_record(rec: dict) -> list[str] | None
    """The Python reference of the SPL projection: [cat, f00, ..., f27] or None for a category the
    IR does not carry. Case-sensitive path lookup over WEB_PATHS, exactly as SPL does it, so the
    docker test can compare SPL output with it row for row."""
def row_to_record(row: Sequence[str]) -> dict
    """A flat diagnostic record that parser.parse_record reads: {"category": canonical name,
    field: value, ...} with typed slots decoded and empty cells left out."""
def read_ir(paths, *, window: tuple[float, float] | None = None,
            stats: Counter | None = None) -> Iterator[dict]
    """IR files (.csv, .csv.gz, comment lines) → flat records, window applied (section 4.3)."""
def census_stats(paths) -> Counter                      # dropped-row counters → parse_stats keys
def write_ir(rows, path, meta: dict) -> int
def spl(cfg_or_none=None) -> dict[str, str]             # macro name → definition (section 6)
def macros_conf() -> str                                # the text of default/macros.conf
def schema_json() -> str                                # splunk/ui/src/engine/ir_schema.json

def run(*, cfg: Config, baseline: Sequence[Path], live: Sequence[Path],
        baseline_window: Sequence[tuple[float, float]] | None = None,   # several blocks (7.4)
        live_window: tuple[float, float] | None = None, tune_apply: bool = True,
        learn: bool = False, detail: bool = True, state_dir: Path | None = None,
        workers: int = 1) -> dict
    """The browser's default flow, in Python: build_baseline on the baseline IR, tune (apply the
    suggested outlier threshold when tune_apply), detect(detail=True) on the live IR, then the
    heuristic analyst, exactly as `webprint detect` does it. Returns the report. The state
    directory, when given, keeps the saved state (for the state comparison)."""
```

CLI (`python -m webprint.ir ...`; `cli.py` is not touched):

```
python -m webprint.ir project LOG... --out X.wpir.csv.gz [--extras-out Y.wpir.csv.gz] [--window a,b]
python -m webprint.ir records IR... --out records.jsonl [--window a,b]    # IR → flat records
python -m webprint.ir run --config C.json --baseline IR... --live IR... [--baseline-window a,b[;c,d...]]
                          [--live-window a,b] [--no-tune] [--learn] --report R.json
                          [--results R.results.jsonl] [--state DIR] [--workers N]
python -m webprint.ir canonical REPORT.json                               # section 5.3
python -m webprint.ir macros                                              # macros.conf text
python -m webprint.ir schema                                              # ir_schema.json text
python -m webprint.ir demo --out docs/demo/data [--seed 7]                # section 19
python -m webprint.ir fetch --url https://host:8089 --earliest .. --latest .. --out DIR  # optional
```

`records` produces JSONL of flat records, so every existing command (`webprint baseline
records.jsonl ...`) consumes IR too, with any `--workers`.

### 5.2 What must be equal

For the same **inputs**, namely the baseline IR files, the live IR files, the windows, the
config JSON and the pattern library (the default one, or a `--patterns` file shipped with the
config), the browser's default flow (Build baseline → Tune, apply → Analyse) and
`python -m webprint.ir run` must give:

| Output | Equality |
|---|---|
| The report (section 14 of the engine design) including `parse_stats`, `analysis`, patterns, archetypes, emerging, vanished, drift, motifs, campaigns and kill chains | byte-equal after canonicalisation (5.3) |
| `results` (detail rows; JSONL when above 10 000 sessions) | byte-equal after canonicalisation, row by row |
| `tune` output | byte-equal after canonicalisation |
| The saved state | `.npy` files byte-equal; `.json` files byte-equal except `saved_at`; `.gz` files equal after decompression (gzip headers and deflate streams differ between zlib builds and are not compared) |
| `learn` and `append` flows | the same three, after a second detect with `learn=True` and after an append |

Also equal, with tighter checks at stage level (section 16.3): every `WebRequest`/`WafHit`/
`ExtraEvent` after MAP, every `SessionAgg.to_dict()`, every fingerprint (text, signals, tokens),
every vector (indices and float32 values bit for bit), every neighbour score (float64 bit for
bit), every pattern match, archetype assignment and prototype score.

### 5.3 Canonical form

JS numbers do not distinguish `1` from `1.0`, and Python's float `repr` differs from JS's
`Number.prototype.toString` in exponent style. Reports are therefore compared in a canonical
form produced by one function on both sides (`ir.canonical` in Python, `pyjson.canonical` in JS,
tested against each other):

1. Parse the JSON.
2. Every number becomes a float64; an integral value with absolute value below 2^53 is written
   as an integer (`1`), every other value with Python's `repr` (`0.1`, `1e-05`, `1e+16`); `NaN`,
   `Infinity`, `-Infinity` as Python writes them.
3. Objects with keys sorted by **Unicode code point**; separators `,` and `:`; no ASCII escaping.

Strings are compared exactly, which includes every piece of text the engine formats (signal
texts, fingerprints, triage summaries). The JS engine must therefore format numbers in text the
way Python does (5.4).

### 5.4 Python behaviours the JS engine must reproduce (builder B, `engine/py*.js`)

These are the known traps. Each one has a unit test against vectors generated by Python
(`webprint/jsexport.py`, section 9.2).

* **Floats in text**: `round(x, n)` (exact binary value, half-even), `f"{x:.3f}"`, `:.0%`, `:,`,
  `str(float)` (`repr`); implement with exact decimal expansion (BigInt), not `toFixed`
  (fortiprint's `pyFixed` misjudges ties).
* **Integers and floats from text**: `int(s)`, `float(s)` accept spaces, `_` separators, Unicode
  digits, `inf`, `nan`; port the grammar.
* **Strings**: compare and sort by **code point**, not UTF-16 unit (differs above U+FFFF);
  `str.lower()`/`upper()` with full case mappings; `str.isdigit()` and friends on Unicode.
* **Regex**: Python `re` patterns are translated at build time (`jsexport.py` emits the
  sources and flags): `\d` → `\p{Nd}`, `\w`/`\b`/`\s` to their Unicode forms, inline global flags
  to JS flags, `u` flag always; every pattern is tested on a corpus (synth paths, UAs, fuzz) for
  identical match spans.
* **URL decoding**: `urllib.parse.unquote` (errors `replace`), `parse_qsl` key semantics.
* **Hashes**: `zlib.crc32`, FNV-1a + `fmix32` (`token_hash`), `hash32`, sha1 hex prefixes for
  ids (a synchronous JS sha1; `crypto.subtle` is asynchronous). UTF-8 encoding with
  `surrogatepass` (lone surrogates become 3 bytes, not U+FFFD).
* **Time**: `parse_time` (both paths), `datetime.fromtimestamp(ts, UTC)` (microsecond rounding
  half-even before formatting), `strftime` for session ids and ISO strings.
* **Ordered containers**: Python dicts keep insertion order; JS plain objects reorder
  integer-like keys (`"404"`). Use `Map` for every dict whose order matters. `Counter.most_common`
  ties keep insertion order (stable sort).
* **Sums**: the engine fixes the order of every float sum; JS sums in the same order. Port
  `math.fsum` (Shewchuk), `numpy.sum`'s pairwise summation (block of 128, unrolled by 8) where
  `archetypes.py` uses `.sum()`, `np.add.reduceat`/`np.add.at`/`np.cumsum` as sequential loops,
  `numpy.percentile` (linear), `numpy.argmax` (first maximum).
* **Transcendentals**: `math.log1p` of quantised counts takes a finite set of inputs, so JS
  reads a table generated by Python (`LOG1P_QN[j]`, exact hex floats). `int(math.log2(x + 1))`
  follows CPython's `frexp`-based `log2` exactly. `math.log`, `math.sqrt` (exact in both),
  `np.log2` in the drift JSD: compared with the tolerance of 5.5.
* **Random**: `random.Random(seed)` (MT19937 seeding from an int, `random()`, `getrandbits`,
  `_randbelow`, `sample` with both of CPython's algorithms, `shuffle`, `choice`).
* **Matrix products**: `archetypes._stable_ids` uses `@` (BLAS). JS computes it as an ordered
  float64 loop. If a parity test ever disagrees on an id assignment, the fix is a one-line
  change in `archetypes.py` to an ordered loop (coordinated by A, full Python suite re-run); it
  is not papered over in JS.

### 5.5 Tolerances

Default: **none**. Two narrow classes are allowed, each listed by JSON path in
`splunk/ui/test/parity_tolerances.json` and reviewed in code review:

* `T1` values rounded by Python to n decimals from a `numpy.log2`/`math.log`/`math.exp` result:
  equal, or differing by one unit in the n-th decimal (today: `drift.jsd`).
* `T2` none yet (reserved). Adding a path needs a written reason in that file.

Similarity scores, thresholds, counts, ids, signal texts and verdicts are never tolerant.

### 5.6 When the engines disagree

1. The stage-level dump (section 16.3) finds the first diverging object.
2. If the JS port is wrong, fix the port.
3. If the Python engine's result depends on something it should not (BLAS order, platform libm),
   change Python minimally to a fixed-order or table form, in a new helper where possible, and
   re-run the whole Python suite. Builder A coordinates any such change with the concurrent
   Python review; the change is listed in `splunk/PARITY.md` (owned by B).

---
## 6. SPL: macros and searches

All SPL is **generated** from the IR tables by `ir.spl()` and written into
`splunk/app/webprint/default/macros.conf` by `python -m webprint.ir macros`; a golden test keeps
the file current. The page never builds field lists itself: it runs the macros with a time range.
Customers repoint the app by editing `webprint_index` and `webprint_sourcetype` (Settings >
Advanced search > Search macros), which needs no server change and works on Splunk Cloud.

### 6.1 Macros

| Macro | Default definition | Purpose |
|---|---|---|
| `webprint_index` | `index=azure` | where the Event Hub data is |
| `webprint_sourcetype` | `sourcetype="mscs:azure:eventhub"` | the Microsoft Cloud Services add-on's sourcetype |
| `webprint_base` | `` `webprint_index` `webprint_sourcetype` `` | both; also used by `tstats` |
| `webprint_web_terms` | `(FrontDoorAccessLog OR FrontdoorAccessLog OR FrontDoorWebApplicationFirewallLog OR GatewayLogs OR AppServiceHTTPLogs OR HttpLogs)` | raw-term prefilter (bloom filters); generated from `CATEGORY_ALIASES` |
| `webprint_extra_terms` | the extra-source category names | the same for the extra sources |
| `webprint_records` | section 6.2 | one record per row in `wp_rec`, its properties in `wp_p` |
| `webprint_ir_web` | section 6.3 | the web IR |
| `webprint_ir_extras` | section 6.3 | the extra-source IR |
| `webprint_census` | section 6.4 | rows per hour for slicing |
| `webprint_skew` | section 6.4 | lag between `_time` and record time |

All macros are `iseval = 0`, shared with read for everyone and write for `admin`/`sc_admin`
(`metadata/default.meta`).

### 6.2 Records

```
eval wp_b=coalesce(json_extract(_raw, "body"), _raw)
| eval wp_rec=coalesce(json_array_to_mv(json_extract(wp_b, "records")), wp_b)
| mvexpand wp_rec
| eval wp_p=coalesce(json_extract(wp_rec, "properties"), json_extract(wp_rec, "Properties"), wp_rec)
| eval wp_c=lower(coalesce(json_extract(wp_rec, "category"), json_extract(wp_rec, "Category")))
```

* **Shape A** (one record per event: entraprint's HEC loader, the Microsoft Azure add-on when it
  splits records), **shape B** (`{"body": record, "x-opt-...": ...}`: the Cloud Services add-on's
  split records), **shape C** (`{"records": [...]}`, optionally under `body`: whole Event Hub
  messages). The same macro handles all three; `mvexpand` on a single value is a no-op.
* `json_extract` reads the full field value. It is **not** limited by `[kv] maxchars` (10 240) or
  `[spath] extraction_cutoff` (5 000), which silently truncate large WAF and APIM records under
  automatic extraction (entraprint's docker finding). The app therefore does not depend on the
  add-on's `KV_MODE`, and a test record of 12 KB must survive (section 17).
* Builder A measures the cost per event in docker (section 17) for: one `json_extract` per path;
  one multi-path `json_extract(wp_p, p1, ..., pN)` that returns an array, split with
  `json_array_to_mv` (only if null entries keep their positions); and `spath input=wp_p` (only
  if it handles the 12 KB record). The fastest form that passes the fidelity test is generated.
  The contract is the IR, not the internal SPL.

### 6.3 The IR searches

```
`webprint_base` `webprint_web_terms` `webprint_records`
| eval cat=case(wp_c=="frontdooraccesslog", "afd", wp_c=="frontdoorwebapplicationfirewalllog", "waf",
                wp_c=="gatewaylogs", "apim", wp_c=="appservicehttplogs" OR wp_c=="httplogs", "app")
| where isnotnull(cat)
| eval f00=coalesce(json_extract(wp_p, "time"), json_extract(wp_rec, "time"), ...)
| eval f01=..., ...,
       f11=case(cat=="afd", coalesce(json_extract(wp_p, "socketIp"), ..., json_extract(wp_rec, "socketIp")),
                cat=="waf", coalesce(json_extract(wp_p, "details"), json_extract(wp_rec, "details")),
                cat=="apim", coalesce(json_extract(wp_p, "OperationId"), json_extract(wp_p, "operationId"), ...),
                cat=="app", coalesce(json_extract(wp_p, "ScBytes"), ...)), ...
| table cat f00 f01 ... f27
| append [| makeresults | eval cat="~end" | table cat]
```

* `table` gives a fixed header and drops `_raw` and every internal field from the stream.
* The **sentinel row** `~end` comes after all result rows. Its absence means the search did not
  finish (the export endpoint answers a fatally failed search with a truncated or empty 200;
  entraprint's docker finding), and the slice is retried. Builder A verifies in docker that
  `append` keeps the sentinel last on the export stream; if it does not, the fallback is the job
  API (6.5).
* `webprint_ir_extras` is the same with `webprint_extra_terms`, the extra-source codes,
  `EXTRA_FIELDS` and the SPL prefilters of section 4.2.

### 6.4 Census and skew

```
webprint_census:  | tstats count where `webprint_base` by _time span=1h
webprint_skew:    `webprint_base` `webprint_web_terms` `webprint_records` | head 5000
                  | eval wp_t=coalesce(json_extract(wp_rec, "time"), json_extract(wp_p, "time"))
                  | eval lag=_time - strptime(substr(wp_t, 1, 19), "%Y-%m-%dT%H:%M:%S")
                  | stats p01(lag) as p01 p99(lag) as p99 max(lag) as max
```

* The census counts **events**, an upper bound when one event holds many records (shape C); the
  first slice of a plan measures rows per event and the planner rescales (section 7.4).
* The pad is `clamp(ceil(max(|p01|, |p99|)) + 60, 300, 3600)` seconds on both ends; the page
  shows it and the user can override it. **As built:** the pad is 3600 s unless the user
  overrides it. The 5 000-event sample understates the spread (docker: sample extremes 1 069 s,
  all events 3 542 s, because one Event Hub body holds records up to an hour apart), and a pad
  below the spread drops rows at slice edges (a 600 s pad lost 15 rows). The formula, on the
  sample's extremes, is shown as `suggestedPad`, and a warning fires when it exceeds the pad.
  The skew macro also returns `count` and `min`.
* The extra-source prefilter counts come from a third small search
  (`... | stats count by cat, wp_drop`) over the same slice, run only when extras are enabled.

### 6.5 REST

All calls go through Splunk Web's proxy, `/<locale>/splunkd/__raw/servicesNS/<user>/webprint/...`,
with the session cookie and the `X-Splunk-Form-Key` header from the `splunkweb_csrf_token_<port>`
cookie (fortiprint's `rest.js`, reused). Calls are made **from the engine worker** (workers send
same-origin cookies; the page passes the CSRF token at `init`).

* **Primary:** `POST search/v2/jobs/export` with `search`, `earliest_time`, `latest_time`,
  `output_mode=csv`, `count=0`, `auto_cancel=60`. Streamed (section 7).
* **Fallback** (export blocked by a proxy, or the sentinel test fails in docker): create a job,
  poll until `isDone` (checking `isFailed` and `messages`), page `results?output_mode=csv&offset=&count=50000`
  with up to three requests in flight, then `DELETE` the job. Page offsets are checkpoints.
* **Quotas.** At most two slice searches run at once (the default user role allows three
  concurrent searches). Transient 5xx are retried with back-off (fortiprint's rule). A search that
  Splunk finalises early (disk quota, time limit) is split in half and retried, like fortiprint's
  `sliceRange`.
* The page never writes `.conf` files. Saving a macro from Settings uses
  `configs/conf-macros/<name>` only for users with `admin_all_objects`, and is optional.

---

## 7. Ingest: from Splunk (or a file) into the engine

### 7.1 Sources (builder A, `src/ingest/`)

```ts
interface IrSource {
  kind: "splunk" | "file" | "demo";
  plan(req: {purpose: "baseline" | "live", earliest: number, latest: number,
             budgetRows?: number, extras: boolean}): Promise<SlicePlan>;
  open(slice: Slice, signal: AbortSignal): Promise<ReadableStream<Uint8Array>>; // raw CSV bytes
}
interface Slice { id: string; kind: "web" | "extras"; earliest: number; latest: number;   // _time, padded
                  window: [number, number]; estRows: number; }
interface SlicePlan { id: string; purpose: string; window: [number, number]; pad: number;
                      slices: Slice[]; estRows: number; sampled: boolean; blocks?: [number, number][]; }
```

* `SplunkSource` (`splunk.js`, `rest.js`, `spl.js`, `plan.js`): census → skew → slices.
* `FileSource`: user files: IR CSV (`.wpir.csv[.gz]`), raw Event Hub bodies or records
  (`.json`, `.jsonl`, `.gz`; read with the JS port of `records_from_body` and `parser._read`,
  section 9), Python state tar, Python report JSON, webprint run bundles.
* `DemoSource`: static IR files under `demo/data/` (section 19), fetched with `fetch`.
* **As built:** `FileSource` streams IR files (plain, gzip, multi-member gzip) and classifies the
  others (`raw`, `state`, `report`, `bundle`) into `plan.other` for the engine's importers;
  projecting raw bodies to IR in JS is not in `src/ingest/`. The gzip fallback takes fflate's
  `Gunzip` class as an argument (`gunzip.js`), so the bundle decides where fflate comes from.
  Extra-source slices are one per day (the census does not separate them). Partial output of a
  slice that is retried or split is reported through `onDiscard(slice)`.

### 7.2 The byte path (engine worker → pool)

```
fetch(export) → Response.body (ReadableStream<Uint8Array>)
   [file .gz: file.stream().pipeThrough(new DecompressionStream("gzip")); on "Junk found after end
    of compressed data" (multi-member gzip) restart with fflate's Gunzip]
→ RowSplitter (quote-aware scan for row ends; keeps the partial last row) → chunks of ~4 MiB
  of complete rows, transferred (ArrayBuffer) round-robin to pool workers as MAP tasks
→ pool worker: TextDecoder (fatal: false) → CSV parse (ir.js) → window filter → parse rows → items
```

* The splitter only finds row ends (a byte loop that tracks quote parity), so decoding and
  parsing run in parallel in the pool. `TextDecoderStream` is used where the input is already text
  (demo, small files).
* **Backpressure.** The splitter reads only while fewer than `2 × P` MAP chunks are in flight.
* **Integrity.** A slice is complete only when the sentinel row arrived and the stream closed;
  then its row count is stored in `job.json`. A broken slice is refetched from the start; its
  partial MAP output (tagged with the slice id) is discarded.
* **No IR cache.** Slice bytes are parsed as they stream and are not written to storage (they
  hold unredacted URIs and WAF match values, section 20.1), so a re-run, or a job resumed
  before its rows were parsed, fetches its window again.

### 7.3 CSV parser (`ir.js`)

RFC 4180: quoted fields with `""` escapes and embedded newlines; unquoted fields verbatim; a
header row maps column names to slots (so column order in the stream does not matter); comment
lines `#wp ` skipped. It yields `{cat: number, vals: (string|undefined)[]}` into a reused array.
Typed slots are decoded lazily by the parser (only rows that are not rejected pay `JSON.parse`).
Target: >= 150 MB/s per worker on ASCII-heavy rows (section 18).

### 7.4 Slice and sample planning (`plan.js`)

* **Slice size**: from the census, slices hold about `slice_rows` rows (default 1 000 000;
  never less than 5 minutes or more than 24 h), aligned to the hour.
* **Budget**: `budgetRows` (default 1 000 000 for a baseline, unlimited for live; lowered from
  20 000 000 after the measurements in PERFORMANCE.md "Sizing"). When the
  window holds more, the planner chooses **blocks**: whole periods of `block_hours` (default 12),
  separated by gaps of at least `idle_gap` (so no session spans two blocks), chosen by a seeded
  stratified rule (every weekday and both halves of the day represented, newest first) until the
  budget is filled. The plan (block list) is saved in the baseline's state metadata and shown in
  the Data view.
* The plan is deterministic for the same census and settings, and the Python side receives the
  same blocks as windows (`ir.run --baseline-window` accepts a list), so sampling never breaks
  parity.

---

## 8. The browser engine: process model and the plan

### 8.1 Processes

| Context | File | Role |
|---|---|---|
| Page | `pages/webprint.js` (IIFE) | UI only. Never holds engine data beyond what the current view shows (pages of columns). |
| Engine worker | `pages/engine.worker.mjs` (name `engine`) importing `engine.host.mjs` | RPC host, jobs and checkpoints, ingest, the plan's coordinator (PARENT work), the store's coordinator, WebGPU device. |
| Pool workers | the same `engine.worker.mjs`, names `pool-0` ... `pool-{P-1}` | MAP / JOIN / REDUCE / FPRINT / EMBED tasks, vector shards, CPU kernels (WASM or JS), OPFS sync access handles. |
| Render worker | the same file, name `render` | OffscreenCanvas WebGL2 scatter (archetype and embedding maps), hit-testing. |

* Pool workers are created by the engine worker (nested dedicated workers, Chromium 69+), each
  `` new Worker(`${base}engine.worker.mjs`, {type: "module", name: `pool-${i}`}) `` where `base` is
  computed from `self.location.href`. If nested creation fails, the page creates them and hands
  the engine worker a `MessagePort` to each (`MessageChannel`); the code path after that is the
  same.
* `P = clamp(hardwareConcurrency - 1, 1, 8)`, lowered so that `P × per-worker budget` fits
  `deviceMemory` (assume 8 GB when undefined); the Settings view can override it.
* If the engine worker does not start within 8 s, the engine runs on the page thread with
  `scheduler.yield()` every ~10 ms (rung R4). Unlike fortiprint, a worker crash after start
  **rejects every pending call** and restarts the worker; the job resumes from its checkpoint.

### 8.2 The plan

The stages are the Python plan (`DESIGN.md` 2.3) with the same keys, shards (64 join shards, 64
entity partitions, 16 motif shards) and orders:

```
MAP      pool: CSV rows → items → wire tuples routed to join runs (t:, b:), entity runs, x: runs
         sorted runs; in memory below spill_records per destination, else spilled to OPFS
JOIN     pool, one task per join shard: k-way merge → joins 1-2, b-facts, joins 3 and 5, patches,
         views() → entity runs
REDUCE   pool, one task per entity partition: merge → patches → dedup → Sessionizer → SessionAcc
         (+ MotifAcc) → SessionAgg → NetGroupFilter → aggregate spill + projections;
         x: runs → episodes
PARENT   engine worker: distributed marks, BlockIndex, BatchStats, FirstUse, site_via, window
FPRINT   pool, per partition: marks → fingerprint (in order for a baseline) → tokens → PatternView
         → library match → motif observations, campaign candidates → df counts
STOPLIST engine worker: learn the stop-list from the merged document frequencies (baseline only)
EMBED    pool: tokens → sparse rows (CSR), prototype scores, archetype assignment
STORE    engine worker: rows merged by (start, entity) → segments (unique collapse) → shards
DETECT   ladder: search_many (k, own entity) → OUTLIER; eligible → links → union-find → CLUSTER
PATTERNS engine worker (motif shards in the pool): motif mining, archetype populations, drift,
         emerging, vanished, campaign linking, kill chain
TRIAGE   engine worker: heuristic analyst, report, results; run written to OPFS
```

* **Determinism rules** (the Python ones, unchanged): chunking does not exist on the JS side as a
  concept that can change output (row assignment to MAP workers only changes `seq`, which only
  breaks ties between identical items); merges are total orders; the coordinator combines task
  outputs by shard or partition index, never in completion order; nothing in a report depends
  on P, the rung, the storage backend or timing.
* **Wire tuples** cross workers as binary batches (`compute/codec.js`): a per-batch string table
  plus typed columns, transferred. Builder B defines each tuple's field list (mirroring
  `parser.wire`, `SessionAgg.to_wire()`, projections); builder C's codec encodes any tuple of
  `string | number | boolean | null | tuple`. Numbers are float64 (ints are exact below 2^53).
* **Spill**: sorted runs of encoded frames in OPFS (`jobs/<id>/spill/<stage>/<dest>/<task>.run`),
  merged with a heap holding one frame per run (fan-in 64). With no OPFS, runs go to IndexedDB
  (rung S2) or stay in memory (S3, with a hard row cap and a warning).
* **Memory**: rows are never kept as JS objects past MAP; aggregates travel as wire tuples; the
  store is typed arrays; the coordinator keeps the columnar per-session arrays of detect
  (about 64 bytes a session) and reads fingerprints back only for the anomalies it reports,
  as the Python engine does.

### 8.3 Cancel, progress, checkpoints

Every task checks an abort flag between batches of 4 096 items. Progress events
(`{job, stage, done, total, unit, rate}`) are emitted at most 4 times a second. A stage's output is
complete when every task of the stage has written its runs and `job.json` lists the stage as
done; a resumed job restarts the first unfinished stage from its inputs.

* **Cancel.** The page's Cancel settles the caller's promise at once and sends
  `cancel({callId})`; the engine aborts that call's `AbortSignal` and the method stops at its
  next checkpoint. Methods that change the session, the store or the ladder (`init`, `bench`,
  `buildBaseline`, `tune`, `detect`, imports, `clear`, config changes; `EXCLUSIVE` in
  `worker/host.js`) run one at a time in arrival order, so a build started after a cancelled
  one waits for it to stop, and two runs never share the shards or the GPU uploads.
* **Pool crashes.** An unpinned task is retried once on the restarted worker. A task pinned to
  a worker (vector shards) or one that transferred its buffers is rejected with `WorkerCrash`;
  the pool's `epoch` counts restarts, and a shard runtime reloads its shards when the epoch, the
  store (`uindex().key` starts with the store's `uid`) or its version changes, re-running a
  search interrupted by a crash once. Every shard runtime names its shards `r<n>s<m>` and drops
  only its own, so a benchmark never touches the active rung's shards.

---

## 9. JS module layout

Root: `splunk/ui/`. Sources in `src/`, ES modules, bundled by `build.mjs` (esbuild) into
`pages/webprint.js` (page), `pages/engine.host.mjs` (everything that runs in workers) and
`pages/engine.worker.mjs` (a 40-line shell importing `./engine.host.mjs`). Owners: **A** SPL/IR,
**B** engine port, **C** compute ladder, **D** UI and packaging.

### 9.1 Tree

```
splunk/ui/
  package.json, package-lock.json, build.mjs, package.mjs                      D
  tools/check_package.mjs, tools/appinspect.sh, tools/notices.mjs              D
  tools/parity_dump.mjs                                                         B
  tools/build_wasm.mjs                                                          C
  src/
    engine/            Python counterpart in parentheses                        B (except ir*)
      ir_schema.json   generated by `python -m webprint.ir schema`               A
      ir.js            CSV → {cat, vals}, typed slots, window filter (ir.py)     A
      generated/       written by `python -m webprint.jsexport` (B):
                       tables.json (config constants, regex sources+flags, STATIC_EXT, ...),
                       library.json (pattern library), catalogue.json, log1p_qn.json,
                       vectors.json (test vectors for py* helpers)
      pyfmt.js pyjson.js pymath.js pyrandom.js pystr.js pytime.js pyre.js        (stdlib behaviours, 5.4)
      hash.js          crc32, fnv1a+fmix32, hash32, sha1                         (embed, sketch, parser)
      net.js           IPv4/IPv6, subnets, CIDR classifier (fortiprint net.js)  (config/enrich)
      config.js        defaults, validation, Config ↔ JSON                       (config.py)
      route.js waf.js parser.js extras.js                                        (route, waf, parser, extras)
      correlate.js enrich.js sessionize.js motifs.js aggregate.js sketch.js      (same names)
      baseline.js      Profile, Vocab, PopularityTable, FirstUse, ProfileStore   (baseline.py)
      fingerprint.js embed.js                                                    (same names)
      patterns.js archetypes.js campaigns.js patternrun.js                       (same names)
      plan.js          MAP/JOIN/REDUCE/FPRINT/EMBED task functions, tuple specs, comparators (parallel.py)
      pipeline.js      buildBaseline / extendBaseline / detect / tune / learn over a Runtime (engine.py)
      report.js analyst.js catalogue.js                                          (engine report, analyst, catalogue)
      state.js         State ↔ files (Python state v2 layout) via vdb/fs         (engine.State)
      graphmodel.js    client → session → route/host/backend, WAF rules, campaigns (graph.py, adapted)
      project.js       PCA (seeded block power iteration), UMAP (umap-js, seeded, precomputed kNN)
      index.js
    ingest/            sources, REST, SPL runner, slice planner                  A
      source.js splunk.js rest.js spl.js plan.js files.js demo.js splitter.js
    compute/           runtime                                                   C
      caps.js bench.js ladder.js pool.js executor.js codec.js spill.js
      sched.js jobs.js memledger.js kernels.js (JS scoring kernels)
    gpu/               WebGPU                                                    C
      device.js scorer.js score_tile.wgsl topk.wgsl links.wgsl
    wasm/              WASM SIMD                                                 C
      kernels.wat loader.js kernels.gen.js (base64, generated by tools/build_wasm.mjs)
    vdb/               vector store and files                                    C
      store.js segment.js topk.js unionfind.js npy.js gz.js tar.js
      fs.js (OPFS sync / OPFS async / IndexedDB / memory backends) statefs.js locks.js
    worker/            RPC                                                       C
      entry.js (→ engine.worker.mjs; role by self.name) host.js roles.js
    app/               page side of the RPC                                      C
      engine-client.js demo-hooks.js
    render/            render worker (OffscreenCanvas WebGL2 scatter)            D
      scatter.js scatter.glsl.js
    ui/                Preact views                                              D
      main.jsx app.jsx env.js format.js charts.jsx style.css
      components/ (VirtualTable, Panel, Tiles, Sparkline, Badge, Progress, CapabilityBanner,
                   SessionPanel, Explain, Timeline)
      views/ overview.jsx anomalies.jsx patterns.jsx campaigns.jsx graph.jsx data.jsx settings.jsx
  test/                node --test                                               (owner per file, 16.1)
  test/browser/        Playwright                                                (16.4)
  bench/               benchmark harness                                         C
```

### 9.2 `webprint/jsexport.py` (new file; builder B)

`python -m webprint.jsexport --out splunk/ui/src/engine/generated` writes the tables the port
needs from the Python modules (never hand-copied): every config constant the engine reads, every
regex as `{source, flags}` (translated by `pyre.js` at build time and tested), the default
`Config` as JSON with field types and validation ranges, the pattern library
(`patterns list --json`), the catalogue, `LOG1P_QN`, `GAP_EDGES`, and test vectors for the
`py*.js` helpers (5.4). A golden test (`tests/test_js_parity.py`) asserts the files are current.

### 9.3 Interfaces between engine (B) and runtime (C)

```ts
// B provides (plan.js); pure functions, importable in any worker, no DOM, no I/O.
mapTask(rows: IrRowBatch, cfg, ctx): MapOut              // runs per destination: {dest, tuples[]}
joinTask(merged: Iterable<Tuple>, cfg): JoinOut
reduceTask(merged: Iterable<Tuple>, cfg): ReduceOut      // aggs (wire), projections, episodes, stats
parentMerge(projections: ReduceOut[], cfg): Broadcast
fprintTask(aggs: Iterable<Tuple>, b: Broadcast, profilesPart, cfg, mode): FprintOut
embedTask(tokens, stop, cfg): CsrBlock + pattern columns
comparators: {joinKey, entityKey, aggOrder, ...}          // total orders, code-point string compare

// C provides (compute/executor.js): runs a stage over the pool, spills, merges, in index order.
runStage(stage: StageSpec, inputs: RunSet, opts: {abort, progress}): Promise<RunSet>

// C provides (vdb/store.js): the semantics of store.py, exactly.
class SparseStore {
  add(rows: CsrBlock, meta: RowMeta): void               // unique collapse per segment, ages
  kill(rows: Int32Array): void; compact(): void; stats(): StoreStats
  searchWithOwn(q, k, entity, excludeIds): Hit           // interactive; always CPU
  searchMany(Q: CsrBlock, opts: {k, entities: Int32Array, excludeIds}): Promise<BatchHits>
  linkBlocks(Q: CsrBlock, thr, entities, clusterKeys): AsyncIterable<LinkBlock> // deg, best, pairs
  loo(rows: Int32Array): Promise<Float64Array>
  toFiles(fs, dir) / static fromFiles(fs, dir)           // Python vectors/ layout, byte-equal
}
// B implements union-find, cluster numbering and star statistics (engine._clusters) on top of
// LinkBlock, exactly as engine.py does.
```

`LinkBlock` contract: exact `deg` (links to rows of other entities at score >= thr) and exact
`best` per query; `pairs` whose union-find closure equals that of the exact link set (C may
reduce pairs differently from `engine._link_block`; components, and therefore clusters, are the
same, which section 16.3 tests).

---
## 10. Compute ladder: capability detection, benchmark, kernels

### 10.1 Rungs

| Rung | Name | Batch scoring (search_many, links, loo, kNN) | Plan stages | Needs |
|---|---|---|---|---|
| R0 | `gpu` | WebGPU tiles + exact CPU re-score of candidates | pool (R1 or R2 kernels) | secure context, adapter, device, the benchmark |
| R1 | `wasm` | WASM SIMD kernels in P pool workers | pool | `WebAssembly.compile` allowed (no CSP block), SIMD validates |
| R2 | `js` | JS typed-array kernels in P pool workers | pool | module workers |
| R3 | `single` | JS (or WASM) in the engine worker, P = 0 | engine worker | a module worker |
| R4 | `main` | JS on the page thread with `scheduler.yield` | page thread | nothing |

Interactive single queries (session panel neighbours, query by example) always use the CPU
inverted index in the coordinator: GPU dispatch latency exceeds the work.

**Storage rungs** are independent: S0 OPFS with sync access handles (in workers), S1 OPFS
async (no sync handle available), S2 IndexedDB (`durability: "relaxed"`, fortiprint's
generation CAS), S3 memory only (nothing persists; a banner says so).

### 10.2 Capability detection (`compute/caps.js`)

Run once in the engine worker at `init` (about 100 ms), extended from `edge.md` section 3:

```ts
interface Caps {
  secure: boolean; coi: boolean; cores: number; memGB: number;        // deviceMemory ?? 8
  workers: boolean; nestedWorkers: boolean;
  wasm: boolean; wasmCompileAllowed: boolean; wasmSimd: boolean; wasmRelaxed: boolean;
  gpu: null | {vendor: string, architecture: string, features: string[],
               maxBinding: number, maxBuffer: number, maxWorkgroupStorage: number, isFallback: boolean};
  opfs: boolean; opfsSync: boolean; idb: boolean; buckets: boolean;
  persisted: boolean | null; quota: number | null; usage: number | null;   // navigator.storage
  gunzip: boolean; brotli: boolean; f16: boolean;
  yield: boolean; postTask: boolean; loaf: boolean; webLocks: boolean;
  webgl2: boolean; offscreen: boolean;                                    // OffscreenCanvas + WebGL2
  jit: {ms: number, ok: boolean};                                         // 10.6
  ua: {brand: "Edge"|"Chrome"|"other", major: number};                   // userAgentData when present
}
```

* `wasmCompileAllowed`: `await WebAssembly.compile(MIN_MODULE)` in try/catch (a CSP without
  `'wasm-unsafe-eval'` throws a `CompileError`/`EvalError`).
* `gpu`: `requestAdapter({powerPreference: "high-performance"})`, then `requestDevice` with the
  adapter's `maxStorageBufferBindingSize`, `maxBufferSize` and optional `shader-f16`,
  `subgroups`, `timestamp-query`. `adapter.info.isFallbackAdapter` (SwiftShader, as in the
  test flags) is recorded; a fallback adapter is benchmarked like any other and usually loses.
  `device.lost` drops the session to the next rung and emits `capsChanged`; the current job
  step is re-run on the new rung (results are identical).
* `opfsSync`: a pool worker opens a probe file with `createSyncAccessHandle()`.
* No adapter (VDI, blocklisted GPU, Edge Lockdown) is a normal outcome, not an error.

### 10.3 Micro-benchmark (`compute/bench.js`) and rung choice

1. Generate a seeded synthetic store: 20 000 rows × 48 non-zeros (a Zipf column
   distribution like real tokens) and a block of 256 queries from the same distribution.
2. Time `searchMany(k=3)` on each available rung after one warm-up, up to 600 ms in total:
   R0 (upload + dispatch + readback + re-score), R1, R2 with the planned P.
3. **Correctness first**: each rung's `BatchHits` must equal the R2 reference exactly; a rung
   that differs is disabled for the session and the reason is shown (this guards against GPU
   driver bugs).
4. Choose the fastest; R0 must win by 15% to be chosen (readback and device loss have costs the
   small benchmark underestimates). Batch sizes for R0 (B) are also chosen here: the largest of
   256/512/1024 whose tile fits the limits.
5. The decision `{rung, P, B, timings, caps digest, app build}` is cached in OPFS/IndexedDB and
   reused until the app build, browser major version or adapter changes. Settings can re-run it
   or force a rung (`auto|gpu|wasm|js|single|main`); URL `?wp_rung=` forces it for tests.
   A cached or forced `gpu` whose device or shaders do not come up this time (a driver reset,
   a GPU-process crash) steps down to the next available rung, records `fellBack` and logs a
   warning; start-up never fails on it.

### 10.4 WebGPU (`gpu/`)

**Data on the device**: per store segment, the **unique** vectors as CSR: `rowptr u32`, `cols u32`
(two u16 columns packed per u32), `vals f32`; tiled into slices whose buffers stay under
`maxStorageBufferBindingSize` (128 MiB by default; more when the adapter allows). Uploaded once
after a baseline load, kept until the store changes, released on `device.lost` or when the tab
hides for more than 5 minutes.

**Kernels** (WGSL, imported as text by esbuild):

* `score_tile.wgsl`: queries densified into `Qd: array<f32>` (B × 2048, f32). One invocation per
  (unique row, query sub-block of 4): loops over the row's non-zeros in ascending column order,
  `s[b] += Qd[b * 2048 + c] * v`, writes `S[b][row]` for the tile (B × T ≤ 64 MiB). Dispatches are
  sized to about 100 ms of work, to stay well under the Windows TDR watchdog (2 s).
* `topk.wgsl`: one workgroup (256 threads) per query and tile: each thread keeps a private top-K'
  (K' = 32) over a strided slice of `S[b]`, the workgroup merges in shared memory (or with
  `subgroupMax` when available), and writes `K'` (row, score) pairs plus `count_ge(t)` (the
  number of rows at or above the K'-th score). Readback is B × (K' + 1) × 8 bytes per tile.
* `links.wgsl` (cluster links among eligible sessions): for each (query, row) of a tile with
  `S >= thr - 2δ`, append `(q, row)` to a candidate buffer with an atomic counter; a full buffer
  makes the host split the tile and run it again.

**Exactness**. GPU scores are f32 with a different summation order, so they are candidates only.
For unit vectors the error of an f32 dot of n terms is below `n × 2^-24 × Σ|q_i v_i| ≤ n × 2^-24`;
with n ≤ 2048 that is under 1.3e-4, and for the real n (≤ 200 non-zeros per row) under 1.2e-5.
The kernels use **δ = 2^-14 (6.1e-5)** with n ≤ 1024 asserted per row (longer rows are scored
on the CPU). Then:

* `searchMany`: for each query, let t be the (k+2)-th best GPU score over all tiles (k neighbours,
  plus one for the excluded own session). Every unique vector with GPU score ≥ t − 2δ is a
  candidate; if more than K' of them fall in one tile (`count_ge` says so), that query is
  re-scored on the CPU entirely. Candidates are re-scored exactly by the CPU kernel (f64
  accumulation in ascending column order, the Python order), then expanded to rows and selected
  with the Python rules (ties to the older row, self-exclusion of the session id only, oldest
  rows of a unique vector first). The own-entity best score always comes from the CPU, through
  the entity's rows (cached per entity), as in `store.py`.
* `linkBlocks`: candidates with GPU score ≥ thr − 2δ are re-scored exactly and kept if ≥ thr.
* `loo` and the UMAP kNN use the `searchMany` path.

So every rung returns bit-identical results. f16 storage is not used (it would widen δ to ~1e-3
and make candidate sets large near thresholds such as 0.97).

### 10.5 WASM SIMD (`wasm/`)

One hand-written module, `kernels.wat`, assembled at build time by `tools/build_wasm.mjs` with
the `wabt` package into `kernels.gen.js` (`export const KERNELS_B64 = "..."`, committed; the
build checks that a rebuild gives the same bytes). `loader.js` decodes it and calls
`WebAssembly.compile(bytes)`; no `instantiateStreaming`, no `.wasm` file in the package.

Exports (memory is the shard's CSR/CSC, laid out once and kept; views refreshed after `grow`):

* `score_inverted(qcols, qvals, nq, acc)`: the Python scoring order: for each query column in
  ascending order, `acc[u] += f64(q) * f64(v)` over the column's postings (scalar f64 scatter;
  SIMD does not help a scatter, but WASM avoids JIT dependence under Edge ESM).
* `score_rows_f64x2(rowptr, cols, vals, rows, Qd, B, out)`: row-wise scoring of a dense query
  block, two queries per `f64x2` lane pair, each (query, row) summed in ascending column order,
  therefore bit-identical to the Python order. Wins on dense, hot-column workloads.
* `topk(scores, n, k, out)`: partial selection with the Python tie rule.
* `link_block(...)`: thresholded row scoring with per-query deg/best and the min-root pairs.

The JS kernels in `compute/kernels.js` have the same signatures and results; the benchmark picks
per workload between `score_inverted` and `score_rows_f64x2` as well as between WASM and JS.

### 10.6 Edge Enhanced Security Mode (ESM) probe

`jit = {ms, ok}`: 16 passes of a multiply-add loop over a 64 K `Float32Array`, timed after one
warm-up. With JIT, this takes about 1 to 3 ms on a laptop; interpreted, 20 to 60 ms. `ok =
ms < 12` (calibrated in the benchmark run of section 18 on Edge with ESM Strict and off). When
`!ok` and the browser is Edge, the page shows a banner:

> Microsoft Edge's enhanced security mode is running this page without its JavaScript compiler,
> so analysis will be several times slower. Ask your administrator to add this Splunk site to
> the `JavaScriptJitAllowedForSites` policy (or turn enhanced security off for this site from
> the padlock icon).

The probe also feeds the benchmark: under ESM, WASM often beats JS by a wide margin, and the
measured choice handles it.

### 10.7 Scheduling and the main thread

* Page loops (building chart options, merging pages, graph attributes) yield with
  `scheduler.yield()` (fallback `setTimeout(0)` via a `MessageChannel` tick) every ~8 ms.
* Workers yield to their message queue every ~16 ms during long tasks so cancel and freeze are
  seen.
* Long Animation Frames (`PerformanceObserver` type `long-animation-frame`) are recorded in
  development builds and by the Playwright tests (target: no frame over 100 ms during a job).
* Results reach the page as **columns** (typed arrays transferred, plus small string tables),
  paged by window; the page never receives the store, a whole run, or object graphs of more than
  a page.

---

## 11. Storage: OPFS, IndexedDB, checkpoints, sleeping tabs

### 11.1 Layout (OPFS root; the same paths as keys in IndexedDB)

```
webprint/1/
  caps.json                               cached capability and benchmark decision (10.3)
  u-<fnv32(user) hex>/                    one directory per Splunk user (section 20)
    settings.json                         Config overrides and UI preferences
    baselines/<name>/                     a Python state directory, layout of DESIGN.md 12.2:
      CURRENT                             "v0003\n"
      v0003/state.json profiles/ vectors/ patterns/ webprint.json (browser metadata: slice plan,
                                          IR windows, rung used; ignored by Python)
    runs/<run id>/                        one analysis
      report.json.gz  results.jsonl.gz    canonical-form JSON (gzip)
      columns/*.npy                       per-session columns the views page through
                                          (start, end, nn, own, types bits, risk, archetype,
                                          campaign, x/y of the map, ...)
      run.json                            summary, inputs, plan, timings (timings never in the report)
    jobs/<job id>/
      job.json                            steps done, inputs, slice states, rung, P
      ir/<slice>.csv                      cached IR bytes (7.2)
      spill/<stage>/<dest>/<task>.run     sorted runs (8.2)
      out/<stage>/...                     stage outputs needed by later stages
```

`<name>` matches `^[A-Za-z0-9_-]{1,64}$`, the same regex as the Python side (fixing entraprint's
JS/Python mismatch).

### 11.2 Backends (`vdb/fs.js`)

```ts
interface Fs {   // all paths relative to the user root
  kind: "opfs-sync" | "opfs" | "idb" | "memory";
  read(path): Promise<Uint8Array | null>; write(path, data: Uint8Array): Promise<void>;
  openSync?(path): SyncFile;                  // workers with opfs-sync: read/write at offsets
  list(prefix): Promise<string[]>; remove(pathOrPrefix): Promise<void>;
  rename(from, to): Promise<void>;            // OPFS: FileSystemHandle.move; IDB: copy + delete in one txn
  estimate(): Promise<{usage, quota} | null>;
}
```

* `opfs-sync` is used by pool workers for spills and vector shards (synchronous `read`/`write`
  at offsets, no promise per call). The coordinator uses async OPFS.
* `idb` stores files as chunks of at most 8 MiB in one object store keyed `path#i`, with a
  per-file manifest; transactions use `durability: "relaxed"` except the `CURRENT` switch.
* Storage Buckets (when present): bucket `webprint` with `persisted: true` requested, so
  webprint's data is evicted as a unit and does not share fate with other Splunk apps' data.
* `navigator.storage.persist()` is requested when the user builds the first baseline; the
  Settings view shows usage, quota and persistence.

### 11.3 Atomic saves and other tabs

* A state save writes `vNNNN.tmp/`, then renames it to `vNNNN/`, then writes `CURRENT.tmp` and
  renames it onto `CURRENT` (the Python protocol, so an interrupted save leaves the old version
  current). Two previous versions are kept. Unchanged files of a new version are **copied by
  reference** where the backend allows (IndexedDB: the manifest points at the old chunks;
  OPFS has no hard links, so unchanged segments are kept in a shared `blobs/` directory named by
  sha-1 and referenced from `vNNNN/files.json`; export resolves them).
* Writers take a Web Lock `webprint:<user>:<baseline>` (exclusive); readers take it shared.
  Without Web Locks (IndexedDB rung on an insecure page) fortiprint's compare-and-swap on the
  manifest token is used. A `BroadcastChannel("webprint")` tells other tabs to reload a
  baseline after a save.

### 11.4 Export and import

* **State export**: a ustar of `v<current>/` with every referenced blob resolved (`vdb/tar.js`),
  streamed through `CompressionStream("gzip")` to a download. `tar -xzf` then
  `webprint detect --state <dir>` works.
* **State import**: the reverse; validated before use (every `.npy` header and shape, CSR
  invariants as fortiprint's `validateParts`, JSON schema of `state.json`, format version);
  a failed check rejects the import with the reason.
* **Report import**: a Python report (or results JSONL) opens read-only in every view.
* **IR export**: the cached slices of a job, concatenated with a `#wp` header.

### 11.5 Jobs, checkpoints and sleeping tabs (`compute/jobs.js`)

* A job is a list of steps (`fetch slice i`, `MAP`, `JOIN`, ... `TRIAGE`, `SAVE`). `job.json`
  records each completed step and its outputs. Steps are idempotent from their inputs.
* `document` `freeze`/`resume`, `visibilitychange` and `pagehide` are forwarded to the engine:
  on `freeze` the running step finishes its current batch, flushes, and waits; on `resume` it
  continues. Edge sleeping tabs and Energy Saver freeze dedicated workers as well, so nothing
  relies on work continuing while frozen.
* On load, `document.wasDiscarded` or an unfinished `job.json` makes the Data view offer
  **Resume** (default) or **Discard**. Splunk search jobs are not resumed; their slices are
  refetched unless cached.
* While a job runs, the engine holds a Web Lock and an open IndexedDB connection; this may make
  Edge less eager to freeze the tab (unverified; correctness does not depend on it). The README
  tells admins about the `SleepingTabsBlockedForUrls` policy (name to verify in the Edge policy
  reference).

### 11.6 Memory ledger (`compute/memledger.js`)

Every worker reports the bytes it holds in typed arrays by category (store, spill buffers,
query blocks, GPU buffers mirrored). The Settings view shows it; the executor lowers in-memory
run sizes when the total passes `memory_budget` (default 50% of `deviceMemory`, capped at 6 GB).
`performance.measureUserAgentSpecificMemory` is unavailable without cross-origin isolation and
is not used.

---

## 12. Engine RPC surface (page ↔ engine worker)

`app/engine-client.js` (C) exposes `engine.call(method, args, {transfer, onProgress, signal})`
and `engine.on(event, fn)`. Every reply is `{id, ok, result | error: {name, message, detail}}`.
Long operations run as **jobs** (one at a time per baseline); quick methods run concurrently.

| Method | Kind | Arguments → result |
|---|---|---|
| `init` | quick | `{user, splunk: {root, locale, app, csrf} | null, source: "splunk"|"demo"|"files", baseline}` → `{caps, ladder, settings, baselines, state summary, jobs to resume}` |
| `status` / `caps` / `bench` | quick / job | → status; `bench({force})` re-runs 10.3 |
| `getConfig` / `setConfig` / `resetConfig` | quick | validated with `config.js`; invalid keys come back with messages |
| `planIr` | quick | `{purpose, earliest, latest, budgetRows, extras}` → `SlicePlan` (census, pad, blocks, estimates) |
| `buildBaseline` | job | `{plan | files, name, mode: "replace"|"append"}` → baseline summary |
| `tune` | job | `{outlierPct, margin, apply}` → tune output (engine 12.5) |
| `detect` | job | `{plan | files, learn, detail: true}` → run summary `{runId, sessions, requests, counts}` |
| `cancel` / `resume` / `discard` | quick | `{jobId}`; `cancel` also takes `{callId}` (the page's RPC id), or nothing to cancel every running call |
| `runs` / `openRun` / `deleteRun` | quick | list, open (sets the current run), delete |
| `anomalies` | quick | `{runId, sort, filter, offset, limit}` → columns + string table (virtual table pages) |
| `session` | quick | `{runId, sessionId}` → full anomaly or result row, edges, neighbours, patterns, timing |
| `neighbours` | quick | `{sessionId, scope: "any"|"same"|"other", k}` → hits |
| `queryByExample` | quick | `{sessionId | vector, filters}` → hits and timing |
| `patterns` | quick | `{runId}` → library, counts, archetypes, emerging, vanished, drift, motifs |
| `explain` | quick | `{runId, sessionId}` → every pattern's score, because / against / missing |
| `campaigns` | quick | `{runId}` → campaigns, kill chains, timeline columns (session dots, extra events) |
| `embeddingMap` | job | `{runId, method: "pca"|"umap", maxPoints}` → `Float32Array` x/y, ids, archetype ids, centres |
| `graph` | job | `{runId, scope, entity, maxNodes}` → nodes/edges columns + positions (ForceAtlas2 in the pool) |
| `storeStats` | quick | rows, unique rows, nnz, postings top 10, segments, bytes |
| `irDiagnostics` | quick | per category: rows, fill rate of every slot, rows rejected by reason |
| `exportState` / `importState` | job | tar.gz stream ↔ OPFS |
| `exportRun` | job | `{format: "json"|"csv"|"jsonl"}` (CSV formula-escaped) |
| `importFiles` | job | IR, raw logs, state tar, report |
| `clear` | quick | `{scope: "runs"|"jobs"|"baseline"|"all"}` |

Events: `progress`, `log`, `capsChanged` (device lost, rung change), `stateChanged` (another
tab), `job` (job state), `memory` (ledger, every 2 s while a job runs).

---
## 13. UI views

Preact 11 + ECharts 6 (tree-shaken, no toolbox: it uses `iframe`/`document.write`) + sigma 4.
fortiprint's shell (header with status pills, tabs, progress panel with Cancel, toasts, dark and
light themes from CSS variables) is reused. Every large list is a `VirtualTable` (fixed row
height, windowed rendering, sort and filter done in the engine on columns). Every chart that can
exceed 50 000 points uses ECharts `large: true` or the render worker. Text from data is always
rendered as text (no `innerHTML`). Labels for signal kinds, pattern ids, kill-chain stages and
sources come from `engine/generated/*.json`, so the UI and the engine never disagree on names.

Header pills: data source (Splunk / demo / files), baseline name and version, the current run,
the compute rung (`WebGPU`, `WASM ×7`, `JS ×7`, `single`, `page`), storage (`OPFS`, `IndexedDB`,
`memory`), and warnings (ESM banner, insecure context, InPrivate quota, sleeping-tab resume).

### 13.1 Overview

Tiles: sessions, requests, anomalies by type (OUTLIER / CLUSTER / PATTERN / CAMPAIGN), likely
malicious, clusters, campaigns (new, agentic, full chain), emerging archetypes. Charts: nn_score
histogram (log count) with the outlier threshold line; timeline scatter (session start × nn_score,
coloured by verdict); top entities by risk; entity × signal heatmap; source coverage badges
(`sources` from the report: the four web categories and the five extra sources, "not connected"
when zero, linking to the README section that explains what each adds).

### 13.2 Anomalies

A virtual table of anomalies (risk, verdict, types, entity, display, start, requests, nn_score,
cluster, top pattern, campaign) with filters (type, verdict, kind, pattern, campaign, text) and a
sticky **session panel**: verdict and risk factors, ATT&CK techniques and catalogue ids,
recommended actions, key signals, the fingerprint text, the edge table (virtual), neighbours
(any / same entity / other entities), matched patterns with because / against / missing,
timing (shape, think time, period, jitter), motifs, stages, the campaign link, related sessions,
"Open raw events in Search" (a Splunk search link built from the entity, the host and the session
times; in the demo it is disabled) and "Copy LLM prompt" (`analyst.build_prompt` output).

### 13.3 Patterns

Four panels:

* **Library**: the 28 patterns (and any from the config's library) with family, MITRE, catalogue
  ids, and counts in this run (sessions / entities / anomalies, from `patterns.counts`); a
  pattern opens its matching sessions; a session opens `explain`.
* **Archetype map**: the PCA or UMAP projection of the run's session vectors (`embeddingMap`),
  drawn by the render worker (WebGL2 instanced points; up to 1M points) or ECharts when there
  is no WebGL2. Points coloured by archetype (top 12 by population with the categorical
  palette, the rest grey, unassigned light grey). Centres: projected with the same PCA basis;
  under UMAP, placed at the median of their members (documented in the legend). Emerging groups
  get a halo; anomalies a dark outline. Lasso selection lists the sessions.
* **Emerging, vanished and drift**: emerging groups (kind new/rare, label tokens, sessions,
  networks, top pattern, sample sessions); vanished archetypes (expected vs observed, sample
  entities); drift (JSD and the top archetypes by z); each row with a daily population
  sparkline from `archetypes[].days`.
* **Motifs**: shared motifs (sessions, entities, cluster keys, baseline count, examples) and novel
  motifs.

### 13.4 Campaigns

* **Timeline**: days on the x axis (time across the baseline and the live window), one lane per
  campaign (sorted by max risk), a dot per session sized by requests and coloured by network
  (/24 hashed into the palette), extra-source kill-chain events (process, Key Vault, audit,
  sign-in, Graph) as stage-coloured markers on the same axis, and stage bands for agentic
  campaigns.
* **Kill chain** for the selected campaign: the eight stages (`recon` → `cloud_recon`) as a
  stepper with time offsets, each event's evidence text and join kind (`ip`, `device`,
  `identity`, `/24`), FULL CHAIN / partial, the stages not seen, and the sources that would show
  them.
* **Table** of campaigns (status, new, agentic, patterns, days, sessions, entities, networks,
  success, max risk).

### 13.5 Graph

sigma (WebGL) graph of client → session → route / host / backend, session → WAF rule group,
session → campaign, with node shapes per anomaly type (fortiprint's SDF shapes). ForceAtlas2 and
noverlap run in a pool worker (graphology layouts are pure functions). Scopes: anomalies (the
flagged entities and their other sessions), one entity, one campaign, one cluster. Capped at
`maxNodes` (default 5 000) with anomalies first. With no WebGL2 (GPU-less VDI) the view shows an
adjacency table instead and says why.

### 13.6 Data

* **Source**: Splunk (macro values shown, link to edit them), demo, or files (drop zone).
* **Baseline**: window, row budget, the planned blocks (a strip chart over the window) with
  estimated rows and transfer, Build / Append, the baseline list (name, version, sessions,
  built from), Export / Import state.
* **Analyse**: live window (default: the last whole hour, or the last day), Analyse, learn
  toggle, Re-score (never learns, fixing fortiprint's re-score bug), Tune with histograms of the
  leave-one-out scores and the suggested threshold.
* **Job panel**: steps with state, per-step rate (rows/s, sessions/s, queries/s), slices with
  status (fetched, cached, failed), memory, Cancel / Resume / Discard.
* **IR diagnostics**: rows per category, fill rate of every slot (a slot empty in 100% of a
  category's rows usually means a field spelling the IR does not list), rows rejected by reason.
* **Store**: rows, unique rows, non-zeros, the ten longest posting lists, segments, bytes.
* **Runs**: history, open, export (JSON, CSV, results JSONL), delete.

### 13.7 Settings

* **Configuration**, grouped like the Python `Config` (sessions, detection thresholds, entity
  mode, allow-lists: Front Door backends, APIM VIPs, fronted sites, trusted proxies, known
  scanners, allow CIDRs; sensitive and login routes; threat-intel CIDRs; patterns and layers;
  extra sources, kill-chain window, device map, site identities), validated by `config.js`,
  with Export / Import of the config JSON that `webprint --config` reads.
* **Capabilities and ladder**: the `Caps` table, each rung with its benchmark time, correctness
  check and reason when unavailable, the chosen rung and P, a rung override, Re-run benchmark,
  the GPU adapter description, storage backend with usage / quota / persisted (and a Persist
  button), the ESM probe result, the memory ledger, and the CSP status (WASM allowed or not).

---

## 14. Splunk app layout

```
splunk/app/webprint/                                    (packaged as webprint-<version>.spl)
  README.md                     user-facing: what it does, requirements, macros, Edge policies,
                                HTTPS note, privacy, troubleshooting
  LICENSE                       the repository licence
  THIRD-PARTY-NOTICES.txt       generated from the bundle's metafile + licenses/
  app.manifest                  only if AppInspect asks for it (fortiprint passed without)
  default/
    app.conf
    macros.conf                 generated by `python -m webprint.ir macros` (owner A)
    data/ui/nav/default.xml
    data/ui/views/webprint.xml          <view template="pages/splunk_ui_app.html" type="html" .../>
    data/ui/views/webprint_classic.xml  Simple XML 1.1 + classic_boot.js (fallback)
  metadata/default.meta
  appserver/static/
    classic_boot.js
    pages/webprint.js           page bundle (IIFE, ASCII-only, ~1.5 MB)
    pages/engine.host.mjs       worker bundle (engine, runtime, WASM base64, WGSL text)
    pages/engine.worker.mjs     worker shell
  static/appIcon.png appIcon_2x.png appIconAlt.png appIconAlt_2x.png
```

`default/app.conf`:

```
[install]
build = 100                      # major*10000 + minor*100 + patch (package.mjs checks it)

[ui]
is_visible = 1
label = Webprint
show_in_nav = 1

[launcher]
author = webprint contributors
description = Fingerprints web sessions from Azure Front Door, WAF, API Management and App Service logs (Event Hub) in your browser, finds outliers, clusters, known attack patterns, campaigns and AI-agent kill chains. Splunk Cloud / Splunk Enterprise 10.4+ over HTTPS.
version = 0.1.0

[package]
id = webprint
check_for_updates = 0

[id]
name = webprint
version = 0.1.0
```

`metadata/default.meta`: `[]` `access = read : [ * ], write : [ admin, sc_admin ]`, `export = none`;
each macro the same. Nav: `webprint` (default), `webprint_classic`, `search`.

`.mjs` files are served by Splunk Web without the i18n preamble it prepends to `.js` (fortiprint
finding), so every module and worker is `.mjs`; the page bundle is a classic script (`.js`,
IIFE). Static files are fetched from the versioned path `/static/@<build>/app/webprint/`, which
the `[install] build` bump invalidates on upgrade.

Nothing in the package needs admin at install time: no inputs, no indexes, no saved searches
enabled, no KV store collections, no Python, no binaries.

---

## 15. Build, packaging, `check_package` and the AppInspect gate

### 15.1 Build (`build.mjs`, D)

* esbuild, pinned; `target: ["chrome120", "edge120"]`; `charset: "ascii"`; `lineLimit: 500`;
  `legalComments: "eof"`; no source maps in the package; WGSL and generated JSON imported with
  the `text`/`json` loaders.
* Three outputs (section 9). The worker shell imports `./engine.host.mjs` as an external
  sibling. graphology's blob-worker helper is replaced by a stub (fortiprint's plugin, which
  fails the build if upstream changes) because it uses `blob:`.
* `--demo` writes `docs/demo/` (section 19). `--harness` writes `test/browser/dist/`.
* `THIRD-PARTY-NOTICES.txt` from the metafile: every bundled package's licence and NOTICE files,
  esbuild's legal comments, and `licenses/` fallbacks (fortiprint's generator).
* The build fails on `eval(`, `new Function`, `Function(`, string timers, `document.write`,
  `blob:`, `data:text/javascript`, `importScripts`, `instantiateStreaming`, `compileStreaming`
  and absolute URLs other than documentation and XML namespace URIs.

### 15.2 Packaging (`package.mjs`, D; fortiprint's, extended)

ustar + gzip, entries sorted by path, uid/gid 0, owner names empty, directories `0755`, files
`0644`, mtime `SOURCE_DATE_EPOCH` (else the last commit time, else 0), gzip header mtime 0 and OS
byte 255, no `local/`, no hidden files, no symlinks, no executables. It enforces `[install]
build` = `maj*10000+min*100+patch`, equal versions in `app.conf`, `package.json` and the file
name, reads the archive back to verify it, and writes `dist/webprint-<version>.spl` and `.sha256`.
Two runs give identical bytes (tested).

### 15.3 `tools/check_package.mjs` (D; fortiprint's rules plus these)

| Area | Rule (FAIL unless marked WARN) |
|---|---|
| Layout | only `README.md`, `LICENSE`, `THIRD-PARTY-NOTICES.txt`, `app.manifest`, `default/`, `metadata/`, `appserver/`, `static/`; no `bin/`, `lib/`, `local/`, `lookups/`; no hidden files, `.pyc`, `.map`, `.wasm`, binaries; modes 644/755; owner 0:0 |
| Conf | only `app.conf`, `macros.conf`, `data/ui/**`; every stanza and key known; `app.conf` keys of section 14; versions and build consistent; XML views parse; nav names exist |
| Workers | every `new Worker(` is `` new Worker(`${base}engine.worker.mjs` `` with `type: "module"`; no `SharedWorker`, no `ServiceWorker` registration |
| Scripts | none of the build's forbidden patterns (15.1); `WebAssembly.compile` only in the wasm loader; `URL.createObjectURL` only in `ui/download.js` and never passed to `Worker`, `import()` or a script element |
| Network | no `fetch`/`XMLHttpRequest`/`WebSocket`/`EventSource`/`sendBeacon` to an absolute URL; no CDN host names; `fetch` targets only the Splunk proxy path or `demo/` |
| Data | IP literals only in 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 127.0.0.0/8 and CIDR examples in the config defaults reviewed in `APPINSPECT.md`; no demo or synthetic data in the package |
| Size | bundles ASCII-only, lines ≤ 500 characters, total package < 25 MB (WARN above 10 MB) |
| Notices | every package in the metafile has an entry in `THIRD-PARTY-NOTICES.txt` |

### 15.4 The AppInspect gate (`tools/appinspect.sh`, D)

```
splunk-appinspect inspect dist/webprint-<v>.spl --mode precert --included-tags cloud \
    --output-file dist/appinspect-cloud.json --data-format json
splunk-appinspect inspect dist/webprint-<v>.spl --mode precert --included-tags private_victoria \
    --output-file dist/appinspect-victoria.json --data-format json
```

* Finds `splunk-appinspect` on `PATH`, else in `$WEBPRINT_APPINSPECT` (here
  `/tmp/claude-0/s/345889105001/scratchpad/aienv/bin/splunk-appinspect`), else creates
  `splunk/.venv-appinspect/` and `pip install splunk-appinspect==4.4.1` (gitignored; never packaged).
* Pass: for both tag sets `error == failure == future_failure == 0`, and every `warning` check
  name is listed in `splunk/APPINSPECT.md` with its justification. Exit code 1 otherwise, with
  the offending checks printed.
* `npm run gate` = build → package → check_package → appinspect. `tests/test_splunk_app.py` runs
  the gate when `splunk-appinspect` is available and skips otherwise. Baseline to beat:
  fortiprint 0.1.1 scored cloud 0 failure / 1 warning (`check_hostnames_and_ips`, from demo data in
  the bundle; webprint ships none).
* The real Splunk Cloud vetting runs the same checks through the AppInspect API with the user's
  splunk.com login (not available here); the README says how.

---

## 16. Test plan

### 16.1 Node tests (`node --test splunk/ui/test/*.test.mjs`; `npm test`)

| File | Owner | Covers |
|---|---|---|
| `ir.test.mjs` | A | CSV parser (quotes, newlines, CRLF, comments, header order), typed slots, window filter, golden equality with `ir_schema.json`, `ir.py` vectors |
| `ingest.test.mjs` | A | row splitter across chunk boundaries, multi-member gzip fallback, sentinel detection, slice and block planner (determinism, budget, gaps ≥ idle_gap), REST client against a fake fetch (CSRF, retries, finalized-split, export → job fallback) |
| `py.test.mjs` | B | every `py*.js` helper against `generated/vectors.json` |
| `engine.test.mjs` | B | parser, route, waf, correlate, sessionize, aggregate, motifs on fixtures; fingerprint, tokens, embed; patterns; end to end on the demo IR against the Python report (canonical equality) |
| `vdb.test.mjs` | C | store = brute force (`dot` loop) with every filter; ties; unique collapse; self-exclusion; `searchMany` = `searchWithOwn`; `linkBlocks` components = exact; `loo`; compact; `.npy` round trip byte-equal with Python files; state tar round trip; corrupt inputs rejected |
| `compute.test.mjs` | C | codec round trip; spill + k-way merge = sort; executor results independent of P (1, 3, 8) and of spill threshold; JS kernels = WASM kernels (Node has WASM SIMD); jobs resume after a simulated kill between every pair of steps |
| `ui.test.mjs` | D | formatters, view models (column paging, filters), label tables complete for every signal kind / pattern / stage |
| `package.test.mjs` | D | build twice → identical `.spl`; `check_package` 0 FAIL; forbidden patterns caught on planted samples |

### 16.2 IR fidelity (pytest, `tests/test_ir.py`, A)

* `ir.WEB_FIELDS == parser._FIELDS`; every extras field read by `extras.py` is in `EXTRA_FIELDS`.
* For every fixture in `tests/fixtures/` and the synthetic estate (seed 7 and 3, with extras):
  `webprint` on the raw files and `webprint` on `ir.records(ir.project(raw))` give **identical**
  reports (`dumps_compact` bytes) and identical states (file contents), with workers 1 and 3.
  Plus fixtures for: properties as a JSON string, the two APIM shapes, PascalCase APIM, records
  over 5 KB and 12 KB, odd characters (quotes, commas, newlines, `\u2028`, lone surrogates) in
  URLs and user agents, a header-less IR file, comment lines.
* `macros.conf` and `ir_schema.json` equal freshly generated output (golden).
* Every regex in the generated SPL compiles (entraprint's `regex_literals` checker, reused if
  the SPL contains any regex).

### 16.3 JS parity (pytest, `tests/test_js_parity.py`, B; like fortiprint's)

A module fixture generates the synthetic estate (seed 7), projects it to IR, runs
`python -m webprint.ir run` (report, results, state), and runs `node tools/parity_dump.mjs` on
the same IR, which writes:

* `items.jsonl` (wire form after MAP and JOIN), `aggs.jsonl` (`SessionAgg.to_dict()`),
  `fingerprints.jsonl` (text, signals, tokens), `vectors.jsonl` (indices and float32 bit patterns),
  `neighbours.jsonl` (float64 bit patterns), `patterns.jsonl` (matches, archetype, prototype
  scores), the report, results and state.

Tests compare stage by stage (the first difference is reported with its session id), then the
canonical report, the results and the state. Variants: seed 3; `--entity-mode ip+ua`; learn
(second detect); append; extras off; patterns layers off one at a time; a Python-built state
imported into JS and a JS-built state loaded by Python (both directions give the same detect
report).

### 16.4 Browser tests (Playwright 1.63, Chromium; `splunk/ui/test/browser/`)

Run against the local harness (`http://localhost:<port>/harness.html`, built with `--harness`,
served by a tiny static server that can add headers). Chromium flags for WebGPU:
`--enable-unsafe-webgpu --enable-features=Vulkan --use-angle=swiftshader --use-webgpu-adapter=swiftshader`.

| Spec | Owner | What |
|---|---|---|
| `rungs.spec.cjs` | C | for each forced rung `gpu`, `wasm`, `js`, `single`, `main`: build baseline + tune + detect on the demo IR, export the canonical report → equal to the Python report; record timings |
| `ladder.spec.cjs` | C | auto selection runs the benchmark and picks a rung whose correctness check passed; `device.lost` injected mid-detect → falls to R1 and the report is unchanged; no WebGPU flags → `gpu` unavailable (VDI case); `Content-Security-Policy: script-src 'self'` (no `wasm-unsafe-eval`) → WASM disabled, JS kernels, same report; storage S0/S2/S3 forced → same report; `?wp_pool=0` and nested-worker failure → page-created pool |
| `resume.spec.cjs` | C | CDP `Page.setWebLifecycleState frozen` / `active` during a job → completes with the same report; page reload mid-job → Resume → same report; OPFS quota error simulated → clear error |
| `esm.spec.cjs` | C | `--js-flags=--jitless` → JIT probe fails → ESM banner shown (Edge UA string set), results unchanged |
| `ui.spec.cjs` | D | every view renders on the demo run with no page errors and no long animation frame over 100 ms while idle; virtual table scrolls 100 000 rows; screenshots of every view (light and dark) into `test/browser/out/` |
| `demo.spec.cjs` | D | `docs/demo/index.html` boots, runs, shows the parity badge "identical to the Python engine" |

### 16.5 Python-side tests added

`tests/test_ir.py` (A), `tests/test_js_parity.py` (B), `tests/test_splunk_app.py` (D: golden app
tree from `build`, `check_package`, reproducible `.spl`, AppInspect gate when available). Node
and docker tests are skipped when `node`/`docker` are missing, like fortiprint's. The existing
Python suite must keep passing unchanged.

---

## 17. Docker Splunk HTTPS end-to-end test (A)

`splunk/docker/`: `run_e2e.sh`, `load.py`, `test_e2e.py`, `page_e2e.cjs`, `webprint_test/`
(container-only config: the `azure` index; nothing the app itself needs), `README.md`,
`RESULTS.md`.

1. **Container.** Reuse `wp-https` when it is running and reachable on `https://localhost:8000`
   (admin / `Webprint-test-1`); otherwise create it from `splunk/splunk:latest` with
   `SPLUNK_HTTP_ENABLESSL=true`, `SPLUNK_START_ARGS=--accept-license`, ports 8000, 8089 and 8088,
   and wait for health. The existing `wp-https` does not publish 8088: HEC is then reached with
   `docker exec wp-https curl -k https://localhost:8088/...` (body on stdin), or the container
   is recreated with the port when `RECREATE=1`.
2. **Data.** `webprint synth --out <tmp> --seed 7` (baseline, live, extras). `load.py` sends every
   record to HEC with its own `time` (no shift: the windows are absolute, 2026-12-04 to
   2026-12-15) into `index=azure sourcetype=mscs:azure:eventhub`, in the three shapes of 6.2:
   shape A for the web records, shape B for a tenth of them under `source=shapeB`, shape C (whole
   bodies) for another tenth, so the macro is tested on all three. Plus the 12 KB WAF record.
3. **App.** Build and package (`npm run package`), install with
   `POST /services/apps/local` (`filename=true`, `update=true`) from a path copied into the
   container, restart only if Splunk asks. The app is installed with default limits.
4. **SPL fidelity.** Run `webprint_ir_web` and `webprint_ir_extras` through REST export for the
   baseline and live windows; check the sentinel; compare the rows (as a multiset, after
   sorting) with `python -m webprint.ir project` on the same synth files. Expected: equal. Also
   time per 100k events for each extraction form of 6.2 (recorded in `RESULTS.md`).
5. **Python on SPL output.** `python -m webprint.ir run` on the SPL rows → `report_py.json`; it
   must equal the report on the projected synth rows (and therefore the report on the raw files,
   by 16.2).
6. **Browser in Splunk.** `page_e2e.cjs`: Chromium with the WebGPU flags and
   `ignoreHTTPSErrors`, log in, open `/en-US/app/webprint/webprint`, assert
   `isSecureContext`, `navigator.gpu`, OPFS; set the windows; Build baseline, Tune (apply),
   Analyse, for each forced rung (`?wp_rung=gpu|wasm|js|single`); export the canonical report
   and compare it with `report_py.json`; open every view and screenshot it; record the
   capability table and per-step timings; fail on any page error. Then the classic view boots.
7. **Gate.** AppInspect on the same `.spl` (15.4).
8. **Report.** `RESULTS.md`: versions, row counts, SPL timings, parity per rung, browser step
   timings, screenshots list, AppInspect summary. Exit 1 on any failed check.

`KEEP=1` keeps the data and the container for manual testing.

---
## 18. Performance targets and the benchmark harness (C)

### 18.1 Targets

Measured on the build machine (4 vCPU VM, headless Chromium with SwiftShader WebGPU) and, when
available, on an analyst laptop (8 cores, integrated or discrete GPU, Edge). Like the Python
`docs/PERFORMANCE.md`, a missed target is reported as missed with the measured number and the
reason; nothing is rounded up. Results go to `splunk/PERFORMANCE.md`.

| What | Target |
|---|---|
| Start-up: capabilities + benchmark | ≤ 1.0 s (cached decision: ≤ 150 ms) |
| Page interactive after load (Splunk, warm cache) | ≤ 2.0 s |
| CSV split + parse (`ir.js`), per worker | ≥ 150 MB/s |
| MAP (parse, route, classify, wire), per worker | ≥ 200 000 rows/s (Python: 23 500 / core) |
| JOIN + REDUCE (with `MotifAcc`), per worker | ≥ 150 000 items/s |
| Ingest end to end (network excluded), P = 7 | ≥ 800 000 rows/s |
| FPRINT, per worker | ≥ 20 000 sessions/s (Python stage: 3 700) |
| EMBED, per worker | ≥ 100 000 sessions/s |
| Baseline build, 1M sessions from IR already cached | ≤ 4 min at P = 7 |
| Detect neighbours, 100k live vs 1M baseline | ≤ 5 min CPU pool (P = 7); ≤ 90 s on a discrete GPU; ≤ 3 min integrated GPU |
| Cluster links, 20 000 near-identical eligible sessions | ≤ 15 s, memory flat (no link lists) |
| Interactive neighbour query at 1M rows | p50 ≤ 5 ms, p99 ≤ 25 ms |
| Reload a 1M-session baseline from OPFS | ≤ 3 s to searchable |
| Memory, 1M baseline + 100k live | tab total ≤ 3 GB (ledger + process) |
| UI | no long animation frame > 100 ms during a job; virtual tables 60 fps at 1M rows; archetype map 1M points ≥ 30 fps (WebGL2) |
| Demo estate (≈150k records) in the browser: baseline + tune + detect | ≤ 15 s at P = 3 |
| Parity overhead | none: the same code runs in tests and production |

### 18.2 Harness (`splunk/ui/bench/`)

* `gen_ir.sh`: `webprint synth --scale --records N` → `python -m webprint.ir project` → IR files
  (cached under the scratch directory, never committed).
* `engine_bench.mjs` (Node): stage rates per worker count (1, 2, 4, 7) on the IR, with report
  digests checked equal across worker counts.
* `browser_bench.cjs` (Playwright): the harness page with `?bench=1` runs ingest from local IR
  files, build, tune, detect on each rung, the interactive query mix, reload, and the UI frame
  test; reads `performance` marks, the memory ledger, and Long Animation Frames; writes
  `bench/results/<date>.json` and a Markdown table.
* `kernel_bench.mjs`: the three scoring kernels (JS inverted, WASM inverted, WASM rows) and the
  GPU tile path on synthetic CSR with varied density, for the benchmark's calibration.
* Every run records the machine (CPU, cores, RAM, GPU adapter info), browser version, flags, rung
  and P, and the exact command.

---

## 19. GitHub Pages demo (`docs/demo/`)

Built by `node build.mjs --demo` (D) and `python -m webprint.ir demo --out docs/demo/data` (A):

```
docs/.nojekyll
docs/demo/index.html          sets window.WEBPRINT_SOURCE = "demo"; loads webprint.js
docs/demo/webprint.js  engine.host.mjs  engine.worker.mjs  THIRD-PARTY-NOTICES.txt
docs/demo/data/
  manifest.json               windows, config, expected digests, versions
  baseline.wpir.csv.gz  baseline_extras.wpir.csv.gz  live.wpir.csv.gz  live_extras.wpir.csv.gz
  config.json                 the synth estate's config (allow-lists, device map)
  report.py.json.gz           the Python report on the same IR (canonical form)
  state.py.tar.gz             optional: the Python-built baseline, for "import a state"
```

The demo runs the **real engine** in the visitor's browser: it builds the baseline from the
demo IR, tunes, detects, then compares its canonical report digest with `manifest.json` and
shows "identical to the Python engine (sha-256 …)" or the first difference. GitHub Pages is
HTTPS, so the full ladder is available. The demo data uses the synthetic estate (documentation
IP ranges and the synth's public-looking scanner addresses); none of it is in the `.spl`. A
golden test keeps `docs/demo/data` current with the engine version (regenerated by the command
above), but `report.py.json.gz` is compared by content, not bytes.

---

## 20. Security, privacy and known gaps

### 20.1 Security and privacy

* The app makes no network calls other than to its own Splunk Web origin (the REST proxy) and,
  in the demo, to its own static files. No CDN, no telemetry, no LLM call.
* Data the browser holds: IR rows in memory (there is no IR cache: slices are parsed as they
  stream and not written to storage); aggregates, fingerprints and vectors in OPFS. These
  include client IPs, hosts, routes, user agents, API subscription names and user ids, as the
  Python state does. Request bodies, the Cookie header and request headers outside the kept
  list are not projected. The projection does carry, unredacted, the full request URI with its
  query (`requesturi`, `url`, `csuriquery`), the full Referer and the WAF `matchVariableValue`s
  (the `matches` slot), which Azure fills with the matched part of the request: possibly a
  cookie value, a POST parameter or a header such as Authorization. They reach the **parser in
  memory**, which redacts them as each row is read (`redactUrl` and `redactQuery`, the Referer
  down to its host, `redactMatchValue`, as `waf.py`); only redacted values reach the store, results, exports and storage. With the
  search-job fallback (`rest.js` jobCsv) the raw rows also live in the job's results on the
  search head until the job is deleted or its ttl (900 s) ends. Both READMEs say so. Masking
  secret WAF variables in the SPL itself would be lossless (the raw value of a masked variable
  is never used) and is a possible hardening; it must change `ir.py` and its parity tests
  together.
* OPFS and IndexedDB are per origin, so every Splunk user of the same browser profile on the
  same Splunk host shares the origin. Webprint keeps a directory per Splunk user, offers "Clear
  my data", and states in the README that browser storage is not an access-control boundary;
  shared kiosk profiles should use InPrivate (data then lives only for the session).
* Imported files (IR, state tars, reports, configs) are untrusted: size limits, schema
  validation, `validateParts`-style structural checks, no prototype pollution (`Map`s and
  null-prototype objects), CSV exports formula-escaped.
* Text from logs is rendered as text only; sigma labels and ECharts tooltips are escaped.

### 20.2 Known gaps

* **Splunk Enterprise over plain HTTP** is not a secure context: no WebGPU, no OPFS, no Web
  Locks. The app still works (rungs R1 to R4, storage S2), with a banner recommending HTTPS.
* **Scale ceiling.** A baseline is bounded by the row budget and the browser's disk quota; very
  large estates build the baseline with the Python engine and import it (3.4). Live windows are
  bounded by time and OPFS space (about 1.5 × the IR bytes at peak), not by memory.
* **Event Hub shape coverage** depends on the spellings in `WEB_PATHS`; an unknown spelling shows
  up as an empty slot in the IR diagnostics rather than an error.
* **Index time vs record time.** Records indexed far later than the pad are missed; the skew
  search sizes the pad from the data, and the Data view shows it.
* **Concurrent analyses** of the same baseline in two tabs are serialised by the lock; the
  second waits.
* The LLM analyst is not available in the browser (D12).
* Edge-specific behaviour not verified here: ESM's effect on WASM, sleeping-tab exemptions, and
  policy names other than `JavaScriptJitAllowedForSites`; the README says so.
* Everything in the Python engine's own known gaps (`DESIGN.md` section 21) applies.

---

## 21. Build order and file ownership

Four builders work in parallel. A file has exactly one owner; another builder who needs a change
asks the owner. Generated files are owned by whoever owns the generator. `splunk/ui/package.json`
is owned by D, who adds these dependencies on day one so nobody else edits it:

* runtime: `preact`, `echarts`, `sigma`, `graphology`, `graphology-layout-forceatlas2`,
  `graphology-layout-noverlap`, `graphology-communities-louvain`, `umap-js`, `fflate`;
* dev: `esbuild`, `wabt`, `playwright` (1.63.0, browsers already installed), pinned, with
  `package-lock.json` and `npm ci`.

Scripts: `test` (`node --test test/*.test.mjs`), `build`, `package`, `check`, `gate`, `parity`
(runs `pytest tests/test_js_parity.py`), `browser` (Playwright), `bench`, `demo`.

### 21.1 Assignment A: SPL, IR, Python parity entry, docker harness

Owns:

* `webprint/ir.py` (new; section 5.1), `tests/test_ir.py`, fixtures it adds under
  `tests/fixtures/ir/`;
* `splunk/app/webprint/default/macros.conf` (generated), `splunk/ui/src/engine/ir_schema.json`
  (generated), `splunk/ui/src/engine/ir.js`, `splunk/ui/src/ingest/**`,
  `splunk/ui/test/ir.test.mjs`, `splunk/ui/test/ingest.test.mjs`;
* `splunk/docker/**`; `docs/demo/data/**` (via `ir demo`).

Delivers, in order:

1. **Day 1 (unblocks B, C, D):** `ir.py` tables (`WEB_FIELDS`, typed slots, `EXTRA_FIELDS`),
   `row_to_record`, `read_ir`, `project_record`, `schema`; `ir_schema.json`; a small IR fixture
   set and the synth-7 demo IR under `docs/demo/data/`.
2. Fidelity tests (16.2) green; `run` and `canonical`; `macros.conf` generated.
3. `ir.js` and the ingest layer (sources, splitter, REST, planner) with Node tests.
4. Docker: container, HEC loader, SPL fidelity and timing, Python on SPL rows (17.1-5).
5. With D's package and C/B's engine: the browser steps of 17.6-8 and `RESULTS.md`.

Rule: no edits to existing `webprint/*.py`. If parity needs a Python determinism fix (5.6), A
makes the minimal change, re-runs the full Python suite, and records it in `splunk/PARITY.md`.

### 21.2 Assignment B: the JS engine port

Owns `webprint/jsexport.py` (new), `splunk/ui/src/engine/**` except `ir.js` and
`ir_schema.json`, `splunk/ui/tools/parity_dump.mjs`, `splunk/ui/test/py.test.mjs`,
`splunk/ui/test/engine.test.mjs`, `splunk/ui/test/parity_tolerances.json`,
`tests/test_js_parity.py`, `splunk/PARITY.md`.

Order (each step lands with its parity tests, stage by stage, 16.3):

1. `jsexport.py` + `generated/`; `py*.js`, `hash.js`, `net.js`, `config.js` (vectors green).
2. `route.js`, `waf.js`, `parser.js` (rows and raw records), `extras.js`, `correlate.js`,
   `enrich.js` → items equal.
3. `sessionize.js`, `motifs.js`, `aggregate.js`, `sketch.js` → `SessionAgg` equal.
4. `baseline.js`, `fingerprint.js`, `embed.js` → fingerprints, tokens, vectors equal.
5. `plan.js` with an in-process reference executor (no workers) → equality with P = 1; hands
   the stage specs to C.
6. `pipeline.js` (build, extend, detect with C's store, tune), `report.js`, `analyst.js`,
   `catalogue.js` → report equal without the pattern blocks.
7. `patterns.js`, `archetypes.js`, `campaigns.js`, `patternrun.js` → full report and state equal.
8. `state.js` (Python state v2 read/write), `graphmodel.js`, `project.js`.

Until C's store exists, B uses a brute-force reference store with the same API (kept as the
test oracle in `engine/refstore.js`).

### 21.3 Assignment C: compute ladder, workers, vector store, storage

Owns `splunk/ui/src/compute/**`, `gpu/**`, `wasm/**`, `vdb/**`, `worker/**`, `app/**`,
`splunk/ui/tools/build_wasm.mjs`, `splunk/ui/test/vdb.test.mjs`,
`splunk/ui/test/compute.test.mjs`, `splunk/ui/test/browser/{rungs,ladder,resume,esm}.spec.cjs`,
the harness page and server under `splunk/ui/test/browser/`, `splunk/ui/bench/**`,
`splunk/PERFORMANCE.md`.

Order:

1. **Day 1:** `worker/entry.js` + `host.js` skeleton with the RPC table of section 12 (methods
   returning "not implemented"), `app/engine-client.js` with worker start-up, fallback and crash
   handling; `vdb/fs.js` memory + IndexedDB backends. D can build the UI against it.
2. `vdb/store.js` (exact `store.py` semantics on JS kernels), `npy.js`, `topk.js`,
   `unionfind.js`; `vdb.test.mjs` green against brute force and Python `.npy` files.
3. `compute/codec.js`, `spill.js`, `pool.js`, `executor.js` running B's `plan.js` stages; results
   independent of P and spill size.
4. `caps.js`, `bench.js`, `ladder.js`; WASM kernels and loader; OPFS backends (sync and async),
   `statefs.js`, `locks.js`, `tar.js`; `jobs.js` with checkpoints and freeze/resume.
5. WebGPU scorer (tiles, top-k, links, exact re-score), device-loss handling.
6. Browser specs (16.4) and the benchmark (18), `PERFORMANCE.md`.

#### 21.3.1 As built: corrections and deviations (C)

Recorded by C after implementation; the sections above are kept as written and these notes
take precedence where they differ.

* **Threshold compares are float32** (sections 9, 10.4): NumPy NEP 50 compares a float32 array
  with a Python float in float32, so `range` and `links` compare `score >= fround(thr)`
  (`f32(0.9) < 0.9` in float64, yet `store.py` keeps it). Verified against Python.
* **`SparseStore.links`** returns `{deg, best, roots}` directly (the `engine._links_np` outputs;
  `roots` = the smallest node of the component). Link candidates come in blocks from
  `vdb/links.js` (`cpuCandidates`, GPU `linkCandidates`) and are folded by `foldLinks`; no link
  lists are kept.
* **WGSL lives in `gpu/wgsl.js`** as JS strings (no `.wgsl` files to fetch or bundle). WGSL
  rejects a constant `-inf`, so the "no score" sentinel is the finite `-3.0e38` (`<= -1e38`
  means none). Pipeline creation runs under a validation error scope; an invalid pipeline makes
  the GPU rung unavailable instead of silently falling back per query.
* **GPU top-k** keeps per-thread top-4 lists and an **omitted-score bound** instead of a
  `count_ge` pass: candidates are re-scored exactly on the CPU; the result is accepted only if
  the bound is `< L - 2δ` (L = the exact k+1-th floor, δ = the float32 error bound of section
  10.4); otherwise that query is re-run on the CPU (counted in `status().gpuStats.cpuFallback`).
* **WASM exports** only `score_inverted`, `score_rows_f64x2` and `probe`; top-k selection and
  link blocks stay in JS (`compute/kernels.js` `TopK`, `vdb/store.js` `selectRows`). The WASM
  inverted kernel accumulates in f64 exactly like the JS one (bitwise equal; tested).
  `wasmRelaxed` is not probed (`null`).
* **Benchmark** times CPU rungs first; the GPU timed loop is skipped when its warm-up already
  exceeds 2x the best CPU time (SwiftShader takes ~0.5 s per warm-up). The cached decision is
  keyed by the caps digest and P.
* **Engine worker storage**: the engine worker itself uses OPFS sync handles when available
  (Chromium allows them in dedicated workers); pool workers too.
* **Not implemented**: `blobs/` copy-by-reference de-duplication between state versions
  (each version is written whole; three are kept).
* **Plug-in points for B and D**: B's `plan.js` calls `registerTasks` (`compute/registry.js`)
  and B's `engine/index.js` calls `registerMethods` (`worker/host.js`); add their imports to
  `src/worker/plugins.js`. D's renderer registers with `registerRender` (`worker/entry.js`).
  D's build must emit `engine.host.mjs` from `src/worker/entry.js` and the three-line
  `engine.worker.mjs` shell (`import { start } from "./engine.host.mjs"; start(self);`), as in
  `test/browser/dev/`.
* **Browser specs** run with `node --test` and the `playwright` library (no `@playwright/test`
  runner); they look for Playwright in `node_modules`, `PLAYWRIGHT_MODULE` or
  `/opt/node-tools/node_modules/playwright`.
* Test-only host methods: `selftest`, `testJob`, `diagWrite`, `loseDevice`, `bench*`.

### 21.4 Assignment D: UI views, packaging, AppInspect tooling

Owns `splunk/ui/src/ui/**`, `splunk/ui/src/render/**`, `splunk/ui/build.mjs`,
`splunk/ui/package.mjs`, `splunk/ui/package.json`, `splunk/ui/package-lock.json`,
`splunk/ui/tools/check_package.mjs`, `splunk/ui/tools/appinspect.sh`,
`splunk/ui/tools/notices.mjs`, `splunk/ui/licenses/**`, `splunk/app/webprint/**` except
`default/macros.conf`, `splunk/dist/**`, `splunk/README.md`, `splunk/APPINSPECT.md`,
`splunk/ui/test/ui.test.mjs`, `splunk/ui/test/package.test.mjs`,
`splunk/ui/test/browser/{ui,demo}.spec.cjs`, `tests/test_splunk_app.py`, `docs/.nojekyll`,
`docs/demo/**` except `docs/demo/data/**`.

Order:

1. **Day 1:** `package.json` with every dependency (above), `build.mjs` producing the three
   bundles from stubs, the app tree (`app.conf`, views, nav, meta, icons, README), `package.mjs`,
   `check_package.mjs`, `appinspect.sh` → the gate passes on the skeleton package.
2. Shell (`app.jsx`, header pills, tabs, progress panel, theme), `VirtualTable`, Data and Settings
   views against C's skeleton host and A's demo IR.
3. Overview and Anomalies against Python report files (`openRun` on an imported report works
   before the JS engine is finished).
4. Patterns (library, explain, emerging/vanished/drift, motifs), the render worker and the
   archetype map; Campaigns (timeline, kill chain); Graph.
5. Demo build, screenshots, `APPINSPECT.md`, README; final gate on the release candidate.

#### 21.4.1 As built (D)

* **View model (section 13.8).** The UI talks to the engine only through
  `src/ui/model/api.js` (`Api`).
  * When a report is open (an imported Python report, or the demo fallback), the view queries go
    to `src/ui/model/report.js` (`ReportModel`) on the page. These queries are `summary`,
    `overview`, `anomalies`, `facets`, `session`, `explain`, `patterns`, `campaigns`, `graph`,
    `vectors` and `exportRun`.
  * Otherwise each query goes to the engine, provided `init().methods` lists it.
  * `ReportModel` returns the same shapes the engine must return: column-oriented pages
    `{total, offset, columns}` for tables, and `{nodes, edges, dropped}` columns for the graph.
  * Engine actions that are not registered yet (B) are disabled with a tooltip. This applies to
    building a baseline, detect, learn, tune and the "Copy LLM prompt" button (which needs a
    `prompt` method).
* **Demo parity badge.**
  * When the engine registers `buildBaseline`, `tune`, `detect` and `exportRun`, the demo runs
    the real flow. It then compares the sha-256 of `exportRun({format: "canonical"})` with
    `manifest.report.canonical_sha256`. B must provide that format.
  * Until then, the demo opens `report.py.json.gz` after checking its digest, and the badge reads
    "Python engine report (verified)".
* **Bundles.** `engine.host.mjs` is built from `src/render/entry.js`. That file registers the
  render worker (`registerRender`) and re-exports `src/worker/entry.js`.
* **Render worker.** The render worker draws the archetype map with WebGL2 on an
  OffscreenCanvas. It also runs PCA (seeded subspace iteration) and the graph layout
  (ForceAtlas2, then noverlap). The page falls back to ECharts, or to an adjacency table, when
  WebGL2 or OffscreenCanvas is missing. UMAP is offered only through the engine.
* **Labels.** UI labels come from `src/ui/tables.gen.json`. `tools/ui_tables.mjs` writes it from
  the Python tables, and `--check` reports when it is stale (tested).
* **Extra tools.** These files were not in the original list:
  * `tools/rules.mjs`: the forbidden patterns, worker rule, hosts and IP ranges, shared by the
    build and `check_package`.
  * `tools/icons.mjs`: deterministic PNG icons.
  * `tools/ui_tables.mjs`.
* **`check_package` differences from 15.3:**
  * Script lines over 500 characters are a WARN, not a FAIL. esbuild's `lineLimit` cannot split
    some long string and regex literals in echarts and sigma. AppInspect does not flag them.
  * IP literals in private, loopback and reserved ranges (RFC 1918, 100.64/10, 169.254/16,
    multicast) are allowed besides the documentation ranges.
  * `URL.createObjectURL` is allowed in `webprint.js`, which covers `ui/download.js` and sigma's
    SVG image loader. It is never allowed in a worker, `import()` or a script.
* **Packaging.**
  * Without `SOURCE_DATE_EPOCH` and without git, the mtime is 0.
  * The AppInspect reports are `dist/appinspect-cloud.json` and `dist/appinspect-victoria.json`.
  * `splunk/.gitignore` ignores `.venv-appinspect/`, and `splunk/ui/.gitignore` ignores
    `node_modules/` and the browser-test outputs.
* **`app/webprint/LICENSE`** is a placeholder ("All rights reserved"), because the repository has
  no licence yet. Replace it before publishing.

#### 21.4.2 As built: integration

* The engine pulls Splunk windows itself: `buildBaseline` / `detect` accept `plan` (a SlicePlan
  from `planIr`, or a bare `{earliest, latest, budgetRows}`), and `src/ingest/collect.js` streams
  the slices through the splunkd proxy given to `init` (path made same-origin, CSRF key, export
  with the jobs fallback; a retried slice's partial chunks are dropped). Extra engine methods:
  `planIr`, `irDiagnostics`, `storeStats`, `baselineSummary`, `lastFetch`, `prompt`.
* `pipeline.js` scores through the ladder (`Runtime.searchMany`, `loo`, `links`), so the chosen
  rung (GPU, pool shards) really does the work; before, every rung scored in-process.
* "Copy LLM prompt" is `src/engine/prompt.js`, from `generated/prompt.json` written by the new
  `webprint/promptexport.py`; a run or an imported report answers `prompt` through `ReportModel`.
* Splunk Web caches static files per app build; a reinstall of the same version needs
  `/en-US/_bump` (done by `page_e2e.cjs`).
* Not done: the engine keeps baselines and runs in memory (no `state.js`, no OPFS baselines, no
  checkpointed engine jobs), the batch plan runs in the engine worker rather than on the pool,
  and `embeddingMap` (UMAP) is not registered. `splunk/README.md` section 9 lists these.

### 21.5 Milestones

| Milestone | Done when |
|---|---|
| M0 contracts (day 1) | `ir_schema.json`, demo IR, RPC skeleton, bundle skeleton and a passing gate exist |
| M1 aggregates | JS `SessionAgg`s equal Python's on the demo IR (16.3 stages 1-3) |
| M2 detection | JS report equal without pattern blocks, on R2, P = 1 and P = 3 |
| M3 full parity | full report, results and state equal on R2; on R1 and R0 in Playwright |
| M4 Splunk | docker e2e green on every rung; screenshots; RESULTS.md |
| M5 release | AppInspect gate (cloud + private_victoria) 0/0/0, warnings justified; demo published; PERFORMANCE.md written |

---

## 22. IP search and single-IP targeting

Two features answer "what do we know about this address?". **Search** looks an IP, a range or
an entity up in the run that is open, in the page, with no new computation. **Target** analyses
only that address (or range) over any window against the existing baseline. SPL filters first,
so a target costs a fraction of a full window. Python and the browser give byte-identical reports
for a targeted run, as for any run (section 5). `DESIGN.md` section 24 is the Python half of this
contract.

### 22.1 Decisions

| # | Decision | Why |
|---|---|---|
| T1 | The target is a list of IPv4/IPv6 addresses or CIDRs, validated by one grammar (22.2), the same in Python and JS. Only the normalised CIDR text it produces ever reaches SPL. | Never interpolate user text into a search. Parity needs one definition. |
| T2 | **The filter is on views, after correlation.** A request is the target's when one of its `ip:` views names an address in a target CIDR. The `ip:` entity is the client IP that `sessionize.views` resolved with the join and X-Forwarded-For trust rules (`DESIGN.md` 6.1, 7.1), so a spoofed header cannot pull foreign traffic in or push the target out. Joins and facts still see every row. | The entity already encodes the trust rules. A filter on raw fields would either trust headers or re-implement the rules. |
| T3 | **SPL fetches a superset; the engine decides.** SPL keeps a web row when any IP field it carries (including every hop of APIM's X-Forwarded-For) is in a target CIDR. The engine then applies T2 exactly. | SPL cannot know `afd_backend` / `trusted_proxies`. A superset is always safe. Rows SPL keeps that are not the target's are counted (22.5) and dropped. |
| T4 | **Extra sources are fetched unfiltered** for the window. | Defender `DeviceProcessEvents` has no client IP and joins by device. Entra audit and Graph join by identity, and the identity often comes from an earlier joined episode. An IP filter would break the ARTEX chain (foothold via device). The extra sources are small on the synthetic live day (1 497 extra rows against 54 688 web rows), but a tenant with heavy Graph or Key Vault logging can have more extra rows than web rows, so a targeted plan counts them (`webprint_extras_census`, `plan.extrasEvents`) and the estimate and the UI say they are fetched whole. |
| T5 | **App Service rows behind Front Door or APIM are not fetched.** App Service rows are fetched only when `CIp` is in the target, as for origin-bypass traffic. | Rows behind Front Door carry Front Door's egress address, not the client. They join the target's requests only through the heuristic join 3/5, whose sole effect on the target's sessions is `origin_status`/`sub_status`. Front Door's own status already reflects that. Fetching them would mean fetching every fronted App Service row, about 30% of the web rows. Measured (22.10): no difference for six attacker IPs. Recorded as `partial: origin_join`. |
| T6 | Results that depend on the whole live population are either **not evaluated** (`cluster`, `emerging`, `vanished`, `drift`, `archetype_status`) or **partial**: computed over the targeted sessions and the baseline state only (`campaign`, `motifs`, `batch_popularity`, `related`, `waf_then_success`, `distributed`, `origin_join`). `report.target` lists both. Every view shows them in a banner. | Honest output. Per-session results (OUTLIER, PATTERN, signals, fingerprints, neighbours, kill chain) are valid. |
| T7 | A targeted run **never learns and never changes the state**: `learn` is refused, and patterns run read-only (the pattern state is deep-copied, 13.5 of `DESIGN.md`). The baseline is always built from the full baseline window. | A target is a question asked of the baseline, not new normal behaviour. |
| T8 | Search is a **page-side view query** (`lookup`) answered by `ReportModel`, for engine runs and imported reports alike. | It works in the Pages demo and on imported Python reports with no engine. |

### 22.2 Target grammar (`webprint/target.py` and `splunk/ui/src/engine/target.js`)

`split_items(text)` splits a field on commas and whitespace (`[\s,]+`) and drops empty items.
`parse_targets(items, min_prefix=MIN_PREFIX)` reads each item in turn:

1. Trim it. An empty list gives error `empty`.
2. Length at most 49 characters, else `too_long`.
3. Only `[0-9A-Fa-f.:/]` characters, else `chars`. This also rejects zone ids (`%`), brackets,
   ports and spaces.
4. At most one `/`. The prefix is 1 to 3 ASCII digits and at most 32 (v4) or 128 (v6), else
   `prefix`. Without a prefix, the length is 32 or 128.
5. The address:
   * with a `:`, IPv6: 8 groups of 1 to 4 hex digits, or fewer with exactly one `::`. An
     embedded dotted quad (`::ffff:1.2.3.4`) is rejected, because Python 3.13 changed its
     `str()`.
   * without a `:`, IPv4: 4 decimal parts of 1 to 3 digits, each at most 255, no leading zero
     unless the part is `0`.
   * anything else gives `address`, except an IPv6 text ending in a dotted quad whose value is
     IPv4-mapped (`::ffff:1.2.3.4`), which gives `mapped`.
6. An IPv6 network inside `::ffff:0:0/96` (an IPv4-mapped address in hex, `::ffff:102:304`)
   is `mapped`: the engine and the searches key an IPv4 client by its IPv4 text, so the analyst
   is asked for `1.2.3.4` instead. Net keys (`covers_net`) skip this check.
7. The host bits are cleared (`ip_network(strict=False)`). The prefix must be at least
   `min_prefix`: `{4: 16, 6: 48}` for a target, `{4: 8, 6: 32}` for search. A shorter prefix is
   `too_broad`.
8. The normalised text is Python's `str(ipaddress.ip_network(...))`: `203.0.113.150/32`,
   `203.0.113.0/24`, `2001:db8:5::/64`, lower case, RFC 5952 compression.
9. Duplicates (equal normalised text) are dropped. More than 16 distinct CIDRs is `too_many`,
   reported on the 17th.

Results:

* `cidrs`: the CIDRs sorted by (version, network as an integer, prefix).
* `query`: the trimmed items in the order given.
* `errors`: `[{item, code}]` in input order.

Error codes are the contract. The message texts are UI strings (`labels.js`).

```python
# webprint/target.py (new; PY)
TARGET_VERSION = 1
MAX_TARGETS = 16
MIN_PREFIX = {4: 16, 6: 48}
SEARCH_MIN_PREFIX = {4: 8, 6: 32}
NOT_EVALUATED = ("cluster", "emerging", "vanished", "drift", "archetype_status", "learn")
PARTIAL = ("campaign", "motifs", "batch_popularity", "related", "waf_then_success",
           "distributed", "origin_join")

class TargetError(ValueError):
    errors: list[dict]                     # [{"item": str, "code": str}]

def split_items(text: str) -> list[str]
def parse_targets(items: Iterable[str], min_prefix: dict = MIN_PREFIX
                  ) -> tuple[list[str], list[str], list[dict]]          # (cidrs, query, errors)

@dataclass(frozen=True)
class Target:
    cidrs: tuple[str, ...]
    query: tuple[str, ...]
    window: tuple[float, float] | None = None
    @classmethod
    def parse(cls, items: Iterable[str], window=None) -> "Target"      # TargetError on any error
    def contains(self, ip: str) -> bool        # NetClassifier(cidrs).contains(strip_ip_port(ip))
    def covers_net(self, key: str) -> bool     # net key "a.b.c.0/24" or "x::/64" inside one CIDR;
                                               # "AS13335" and unparsable keys -> False
    def keep(self, view: View) -> bool         # 22.4
    def keep_entity(self, entity: str) -> bool # the same rule on an entity string (agg files)
    def claims(self, r: WebRequest) -> bool    # 22.4
    def payload(self) -> dict                  # {"cidrs": [...], "query": [...], "window": [a, b] | None}
    @classmethod
    def from_payload(cls, d: dict) -> "Target" # worker processes
    def report(self, stats: Mapping, lives) -> dict                     # 22.6
```

```js
// splunk/ui/src/engine/target.js (new; JS). Same names, same results, same error codes.
export const TARGET_VERSION, MAX_TARGETS, MIN_PREFIX, SEARCH_MIN_PREFIX, NOT_EVALUATED, PARTIAL;
export class TargetError extends Error { /* name "TargetError"; .errors [{item, code}] */ }
export function splitItems(text) → string[]
export function parseTargets(items, minPrefix = MIN_PREFIX) → { cidrs: string[], query: string[], errors: {item, code}[] }
export class Target {
  constructor(cidrs, query, window = null)
  static parse(items, window = null)          // throws TargetError
  contains(ip); coversNet(key); keep(view); keepEntity(entity); claims(r);
  payload(); static fromPayload(d); report(stats, lives)
}
```

`target.js` is pure. It imports only `net.js` and `pystr.js`, so the page bundle can import it for
inline validation in the Data view and the search box.

### 22.3 SPL

The generated macros change. `python -m webprint.ir macros` writes them, and the golden test
keeps `macros.conf` current:

| Macro | Definition |
|---|---|
| `webprint_ir_web_body` | `` `webprint_records` \| <pre> \| <typed> \| eval <slots> ``: today's `webprint_ir_web` without its first two macros and without the tail |
| `webprint_ir_tail` | `\| table cat f00 ... f28 \| append [\| makeresults \| eval cat="~end" \| table cat]` |
| `webprint_ir_web` | `` `webprint_base` `webprint_web_terms` \| `webprint_ir_web_body` `webprint_ir_tail` ``: **its expansion is byte-identical to today's** (tested) |
| `webprint_target_ips` | the multivalue `wp_ips` of every candidate client address of a projected web row (below) |

`webprint_target_ips` is generated. Slot numbers come from `WEB_FIELDS` by name and are never
hard-coded:

```
rex field=<apim requestheaders slot> max_match=0 "(?i)\[\s*\"x-forwarded-for\"\s*,\s*\"(?<wp_xff>[^\"]*)\""
| eval wp_xff=if(isnull(wp_xff), null(), split(mvjoin(wp_xff, ","), ","))
| eval wp_ips=case(cat=="afd", mvappend(<afd clientip>, <afd socketip>),
                   cat=="waf", mvappend(<waf clientip>, <waf socketip>),
                   cat=="apim", mvappend(<apim calleripaddress>, wp_xff),
                   cat=="app", <app cip>)
| eval wp_ips=mvmap(wp_ips, trim(wp_ips))
| eval wp_ips=mvmap(wp_ips, case(match(wp_ips, "^\["), replace(wp_ips, "^\[([^\]]*)\].*$", "\1"),
                                  mvcount(split(wp_ips, ":"))==2, mvindex(split(wp_ips, ":"), 0),
                                  true(), wp_ips))
```

`ir.TARGET_IP_FIELDS = {"afd": ("clientip", "socketip"), "waf": ("clientip", "socketip"), "apim":
("calleripaddress",), "app": ("cip",)}` and `ir.TARGET_XFF = ("apim", "requestheaders")` drive
both this macro and its Python reference `target_row_keep` (22.8). The last `eval` is
`config.strip_ip_port` in SPL.

**Dynamic parts.** These are built from normalised CIDRs only, by `ir.target_*` in Python and
`ingest/spl.js` in JS, and the two outputs are byte-equal (vectors, 22.9):

* **Raw-term prefilter** `target_terms(cidrs)`: `(TERM(t1) OR TERM(t2) ...)`, with terms
  de-duplicated in CIDR order. Each term is the whole address or the covering octet-aligned prefix,
  followed by `*`:

  | CIDR | term |
  |---|---|
  | v4 `/32` | `TERM(203.0.113.150*)` |
  | v4 `/24` to `/31` | `TERM(203.0.113.*)` |
  | v4 `/16` to `/23` | `TERM(203.0.*)` |
  | any v6 (`/128` included) | none: the **whole** prefilter is dropped (`""`) |

  The trailing `*` also catches `ip:port`, `\"ip\"` (properties held as a JSON string: `\` is
  not a breaker, so the indexed token is `203.0.113.150\`) and `[v6]:port`. A wrong match costs
  only a row that the exact filter then drops.
* **Exact filter** `target_where(cidrs)`:
  `where isnotnull(mvfilter(cidrmatch("203.0.113.150/32", wp_ips) OR cidrmatch(...)))`.
* **Targeted web search** `target_web_search(cidrs)`: the non-empty parts joined by single
  spaces:
  ``"`webprint_base` `webprint_web_terms` " + terms + " | `webprint_ir_web_body` | `webprint_target_ips` | " + where + " `webprint_ir_tail`"``.
  With no terms, the text is ``"`webprint_base` `webprint_web_terms` | `webprint_ir_web_body` | ..."``.
* **Targeted census** `target_census_search(cidrs)`:
  ``"| tstats count where `webprint_base` " + terms + " by _time span=1h | eval t=_time | fields t count"``.
  With no terms, it is today's census search, unchanged.
* **Extra sources**: `` `webprint_ir_extras` ``, unchanged and unfiltered (T4). A targeted
  plan also runs ``| `webprint_extras_census` | eval t=_time | fields t count`` (generated:
  `tstats count where `webprint_base` (<extra category terms>) by _time span=1h`, a hyphenated
  category written `TERM(...)` because tstats takes no quoted phrase) and records the sum as
  `plan.extrasEvents`, which the estimate shows.
* Defence in depth: both implementations throw unless every CIDR matches
  `^(?:[0-9.]+/\d{1,2}|[0-9a-f:]+/\d{1,3})$` before building text.

**To verify in docker (the UI builder's e2e step):** `TERM(x*)` in a search and in
`tstats ... where`; `cidrmatch` inside `mvfilter` on v4 and v6. Fallbacks, if one fails: the
quoted phrase `"203.0.113.150"` as the prefilter, and
`mvmap(wp_ips, if(cidrmatch(c, wp_ips), wp_ips, null()))` as the filter. Record the result in
`splunk/docker/RESULTS.md`.

**IPv6 has no term.** One IPv6 address has many spellings in `_raw` (expanded
`2001:db8:5:0:0:0:0:96`, leading zeros `2001:0db8:0005::0096`, upper case), and a `TERM` matches
only one of them, while `cidrmatch` and the engine accept all. So an IPv6 target, even a `/128`,
drops the prefilter: the targeted web search reads every web event of the window and keeps the
target's rows with the exact filter, the census is today's, and Investigate offers no raw-events
link for an IPv6 query. An IPv4-mapped v6 address in a log never matches a v4 target, and an
IPv4-mapped target (`::ffff:a.b.c.d`, in any spelling) is refused with the `mapped` code (22.2).

### 22.4 Engine semantics: which requests a targeted run keeps

The filter runs where views are emitted. This is in `parallel._emit_views` in Python and
`plan.js emitViews` in JS. It is never inside `views()`: `_primary`/`emitFact` (the join facts
and their patches) still use the full view list of every request, so the target's Front Door
requests receive their APIM and App Service patches from rows that are not the target's.

```
emit_views(sp, r, seq, cfg, vs=None, target=None, stats=None):
    vs = views(r, cfg) if vs is None else vs
    if not vs: return
    keep = None
    if target is not None:
        keep = {n for n, v in enumerate(vs) if target.keep(v)}
        if keep: stats["target_requests"] += 1
        else:
            stats["target_other_requests"] += 1
            if target.claims(r): stats["target_claimed_requests"] += 1
            return
    for n, v in enumerate(vs):
        if keep is None or n in keep:
            emit(..., (wire(r), v.kind, v.display, v.target, v.peers, n == 0))   # primary flag and
                                                                               # peers unfiltered
```

* `Target.keep(view)`:
  * `ip:` views: the address is `entity[3:].split("|", 1)[0]` (the `ip+ua` form too), and
    `contains(address)` decides.
  * `net:` views: `covers_net(entity[4:])`, so a `net:` session is kept only when the network
    lies wholly inside one target CIDR. Its copies then all come from target addresses, and the
    session is complete. ASN nets are never kept.
  * `key:`, `user:` and `origin:` views are dropped: they mix other clients. An API call by the
    target still reaches its `ip:` session through the ip copy (7.1). A call that the exact Front
    Door join already represents reaches it through the Front Door request.
* Why spoofing cannot move traffic:
  * Front Door: the entity is the TCP `socket_ip`; `clientIp` is used only behind a trusted
    proxy. A foreign client that sends `X-Forwarded-For: <target>` stays itself, and the
    target's own forged header leaves it the target.
  * APIM: X-Forwarded-For is believed only from Front Door's backend or a trusted proxy, and the
    client is the right-most hop that is not a trusted proxy.
  * App Service: `CIp` is the TCP peer.
* `Target.claims(r)` is true when the request was not kept and either `contains(r.client_ip)`,
  or `r.flags & B_XFF` and `contains(r.xff)`. Such a request named the target only through a
  claim the engine does not believe. The count is spoofing evidence and is shown, never
  attributed.
* Requests with no views (allow-listed clients and the like) are not counted.
* Aggregate files (`webprint export` output) given to a targeted detect are filtered by
  `keep_entity(agg.entity)`.
* The batch plan carries the target:
  * Python: `Plan.target: Target | None`, sent to workers as `Target.payload()`;
    `run_plan(..., target=None)`, `aggs_from_paths(..., target=None)`,
    `aggs_from_records(..., target=None)`; `AggRun.target`.
  * JS: `new PlanBuilder(cfg, {purpose, progress, target})`,
    `runPlan(records, cfg, {purpose, progress, target})`; `AggRun.target`.
  * The baseline purpose refuses a target (`ValueError`).
* The cross-session marks run on what is left: `drop_benign_nets`, `mark_distributed` and
  `mark_waf_then_success` (marked partial).

`detect(run, state, ...)` reads `run.target`. The Iterable-of-aggs form takes a `target=` keyword
in Python and the `target` option in JS. When a target is set:

1. `learn=True` raises `ValueError("a targeted run never learns")` (JS: `Error`, same message).
2. `pattern_readonly` is forced to true, so the pattern state is deep-copied and
   `patterns_changed` stays false. The caller never saves the state. JS `EngineSession.detect`
   does not `settle()`.
3. CLUSTER is skipped. `_clusters` is not called; `clusters = {}`, `member = {}` and no session
   gets the `CLUSTER` type. `report.clusters` is `[]`.
4. In `PatternRun`, `populations()` and `emerging()` are skipped. The report gets
   `archetypes: []`, `emerging: []`, `vanished: []` and `drift: {"jsd": 0.0, "top": []}` (the
   existing fallbacks). `_arch(x, full=True)` **omits** `status`.
5. `mine_motifs` and `campaigns` run unchanged on the targeted sessions. Campaigns link against
   the baseline state's campaigns. New campaign ids (`K....`) are local to the run.
6. `report["target"] = target.report(run.parse_stats, lives)` (22.6) is set right after the
   report dict is built, before `prun.finish`.
7. Everything else is unchanged: OUTLIER, PATTERN, CAMPAIGN flags, signals, fingerprints,
   neighbours, results rows, kill chains and the analyst.

### 22.5 Counters

When a target is set, `parse_stats` gains `target_requests`, `target_other_requests` and
`target_claimed_requests`. They are absent otherwise, so the reports of untargeted runs do not
change.

### 22.6 `report.target`

`report.target` is present only in targeted runs:

```json
"target": {
  "version": 1,
  "query": ["203.0.113.150"],
  "cidrs": ["203.0.113.150/32"],
  "window": {"start": "2026-12-14T00:00:00Z", "end": "2026-12-15T00:00:00Z"},
  "requests": 412,
  "other_requests": 1187,
  "claimed_requests": 0,
  "sessions": 1,
  "nets": [],
  "not_evaluated": ["cluster", "emerging", "vanished", "drift", "archetype_status", "learn"],
  "partial": ["campaign", "motifs", "batch_popularity", "related", "waf_then_success",
              "distributed", "origin_join"]
}
```

| Field | Value |
|---|---|
| `window` | the requested analysis window (`ir.run`'s `live_window`, JS `runIr`'s `liveWindow`, the Splunk plan's `[earliest, latest]`), formatted with `engine._iso`; `null` when the run read files with no window |
| `requests`, `other_requests`, `claimed_requests` | the 22.5 counters, 0 when absent |
| `sessions` | the number of targeted sessions |
| `nets` | the sorted entities of the `net:` sessions that were kept |
| `not_evaluated`, `partial` | the module constants, in their order |

`report.window` stays the data-derived window, as today.

### 22.7 Ingest and RPC

* `SlicePlan.target?: string[]` (CIDRs). `Slice.target?: string[]` is set on `web` slices only.
* `makePlan(req, ctx)` copies `req.target`.
* `SplunkSource.plan(req)` runs the targeted census when `req.target` is set.
* `SplunkSource.open(slice)` uses `irSearch(slice.kind, macros, {target: slice.target})`.
* `collect(source, plan)` passes `target` through when it plans a bare request.
* The census of a targeted plan is small, so its slices are large (still at most 24 h).
* `lastFetch` records the target.

`ingest/spl.js`:

```js
export const TARGET_CIDR_RE = /^(?:[0-9.]+\/\d{1,2}|[0-9a-f:]+\/\d{1,3})$/;
export function targetTerms(cidrs) → string                 // "" when any CIDR has no term
export function targetWhere(cidrs) → string
export function irSearch(kind, defs = null, { target = null } = {})      // only kind "web" is filtered
export function censusSearch(defs = null, { target = null } = {})
```

Engine-worker methods (section 12):

| Method | Change |
|---|---|
| `detect` | adds `target?: {ips: string[]}` to `{files?, plan?, learn?, detail?}`. The worker runs `Target.parse(ips, window)` with window `= plan ? [earliest, latest] : null`. A `TargetError` returns `{name: "TargetError", message, detail: {errors}}`. `learn` with a target is an error. The fetch plan gets `target: cidrs`, and the PlanBuilder gets the Target. The result adds `target: report.target`. The run label is `IP <query joined by ", ">`. |
| `planIr` | adds `target?: {ips}` → `SlicePlan.target`, with targeted estimates |
| `runs` | each entry adds `target: {query, cidrs} \| null` |
| `openRun` | the summary adds `target` |
| `lookup` | a new view query (`VIEW_METHODS` in `engine/index.js` and `VIEW_QUERIES` in `ui/model/api.js`), answered by `ReportModel.lookup` (22.8) |

`runIr({..., target = null})` (`engine/run.js`) takes the raw items and window `liveWindow`.
`tools/parity_dump.mjs` takes `--target-ip X` (repeatable) and `--live-window a,b`.

### 22.8 Search (`ReportModel.lookup`) and the UI

**Query** (`ui/model/lookup.js`, `parseQuery(text) → {kind, cidrs, entity, text, error}`):

* `^(ip|net|key|user|origin):\S+` is kind `entity`. An `ip:` entity also runs the IP lookup for
  its address.
* An IP or CIDR (22.2 with `SEARCH_MIN_PREFIX`) is kind `ip` (a `/32` or `/128`) or `cidr`.
* Anything else of 3 or more characters is kind `text`: a case-insensitive substring of
  `entity` or `display`.
* Otherwise the error code from 22.2 is returned.

**`lookup({query, offset = 0, limit = 200, sort = {key: "start", dir: "asc"}})`** works over the
union of `report.results` (every session when the run has detail rows) and `report.anomalies`
(by `session_id`; the anomaly wins). Without results, `coverage` is `"anomalies"`.

```
{ query, kind, cidrs: string[], net: string | null,          // the /24 (/64) of a single IP
  error: string | null, coverage: "results" | "anomalies",
  sessions: {total, offset, columns: {session_id, entity, display, kind, scope, start, end,
             requests, types, anomaly, nn_score, verdict, risk, pattern, campaign, archetype}},
  entities: [{entity, display, kind, scope, sessions, anomalies, requests, max_risk, first, last}],
  verdicts: {verdict: n}, signals: [{kind, sessions}], patterns: [{id, sessions}],
  campaigns: [{id, sessions, full_chain, status, kill_chain}],   // from report.campaigns
  neighbours: [{session_id, entity, score, from}],    // top 10 other-entity baseline neighbours
  related: [session_id],                              // union of the matched anomalies' related
  window: {start, end} | null,
  raw: {spl, earliest, latest} | null,                // null for a v6 range or in the demo
  graph: [{scope: "entity", entity}],                 // one per matched ip:/net:/other entity, <= 20
  target: report.target | null }
```

* **Scope** of a session:
  * `ip` or `cidr`: `kind == "ip"` and its address is in the CIDRs.
  * `net`:
    * a `net:` session whose network contains or overlaps the address or range, or
    * an `ip:` session in the same `/24` (`/64`, from `net_prefix_v4/v6` in the report's
      config, default 24/64) that is not in the CIDRs.
  * `entity`: an exact entity match (and `ip:X|ua` forms).
  * `text`: a substring match.
* `raw.spl` is `` `webprint_base` `` followed by `targetTerms(cidrs)`. It spans
  `window.start - 3600` to `window.end + 3600`. Entities other than IPs use the existing
  `rawEventsSpl`.

**UI** (`src/ui/**`):

* A search box in the header (`data-testid="ip-search"`, placeholder "IP, CIDR or entity").
* `/` focuses it unless focus is in an `input`, `textarea`, `select` or `[contenteditable]`.
  `Enter` opens the **Investigate** tab (`#investigate`, after Graph) with the query, and
  `Escape` clears.
* Inline validation uses `parseTargets`. The query is kept in `focus.lookup` and
  `sessionStorage`.
* The Investigate view (`views/investigate.jsx`) shows:
  * a summary strip (sessions, anomalies, verdict counts, first and last seen);
  * the sessions table (`VirtualTable` with a scope column), which opens the `SessionPanel`;
  * entity rows with "Show in graph" (`showGraph({scope: "entity", entity})`);
  * campaigns with their `KillChain` (FULL CHAIN badge);
  * signals and patterns chips, and neighbours;
  * "Open raw events in Search" (disabled outside Splunk, as in the session panel);
  * "Analyse this IP over another window", which opens Data with the IP prefilled.
* **Data view, "Analyse one IP" card** (`data-testid="target-card"`):
  * fields: IP/CIDR list, From/To (UTC), and Analyse (`detect` with `target`);
  * the learn checkbox is disabled while a target is set;
  * an estimate comes from `planIr({purpose: "live", earliest, latest, target})` in Splunk;
  * in the demo and with files, the IR is read in full and filtered by the engine. The demo's
    window is the live IR's.
* **Targeted banner** (`components/TargetBanner.jsx`, `data-testid="target-banner"`) on every view
  while the open run has `target`:
  "Targeted: 203.0.113.150 (window 2026-12-14 00:00 – 2026-12-15 00:00 UTC) · 412 requests,
  1 session · not evaluated: clusters, emerging and vanished archetypes, drift, archetype status ·
  partial: campaigns (baseline and target only), shared motifs, popularity, related sessions,
  WAF-then-success, distributed marks, App Service joins behind Front Door", plus "spoofed claims:
  N" when `claimed_requests > 0`.
  * Code labels live in `labels.js` (`TARGET_LABELS`).
  * Overview shows "n/a (targeted)" on the CLUSTER tile and the cluster count.
  * Patterns shows "Not evaluated in a targeted run" in the emerging, vanished and drift panels.
* The demo (Pages) runs both features. `python -m webprint.ir demo` also writes
  `report.target.py.json.gz` (target `203.0.113.150`, the demo's live window) and
  `manifest.target_report = {query, file, canonical_sha256}`. The parity badge compares a
  targeted demo run with it.

### 22.9 Tests

| Where | Owner | What |
|---|---|---|
| `tests/test_target.py` (new) | PY | Grammar: valid, normalised, every error code, v6 compression, an embedded quad rejected, prefix bounds, dedupe, 17 items. `keep`: Front Door socket IP; behind a trusted proxy; a forged `clientIp` both ways; APIM via Front Door with a trusted X-Forwarded-For; APIM direct with a spoofed X-Forwarded-For (`B_XFF`, `claims`); App Service via Front Door dropped; App Service direct kept; `ip+ua`; a net covered, not covered, and an ASN. `detect` on the synthetic estate for each of 203.0.113.150, 198.51.100.160, 198.51.100.23, 203.0.113.88, 192.0.2.150 and 91.200.15.27: `report.target`; per session `nn_score`, signal kinds, top pattern and fingerprint text equal to the full run; `clusters == []`; no `CLUSTER`; learn refused; state files byte-unchanged; 203.0.113.150's campaign `full_chain` true with `foothold/mde_proc/device`. Targeted on the full IR equals targeted on `target_row_keep`-filtered IR, except `parse_stats` and `other_requests`. CLI: `detect --target-ip` and errors (exit 2); `--learn` with a target is exit 2. |
| `tests/test_ir.py` | PY | the expansion of `webprint_ir_web` equals the old text; `macros.conf` golden; `target_*` text for v4/32, /24, /20, v6/128, a v6 range and a mix; `fetch(target=...)` builds the targeted web search and the unchanged extras search (fake `export_search`); `tests/fixtures/ir/vectors.json` gains `target` (below) |
| `splunk/ui/test/target.test.mjs` (new) | JS | `parseTargets` and the SPL text equal `vectors.json.target`; the `keep` cases mirror Python's on synthetic requests; `SplunkSource` with a fake fetch runs the targeted census and web search, unfiltered extras, and puts `target` on the web slices |
| `tests/test_js_parity.py` | JS | targeted variants, each with the canonical report and results equal: `203.0.113.150`; `203.0.113.0/24` (a `net:` view kept); `198.51.100.23,192.0.2.150`; v6 (the live IR rewritten `203.0.113.150` → `2001:db8:5::96`, target `2001:db8:5::/64`) |
| `splunk/ui/test/ui.test.mjs` | UI | `parseQuery`, and `lookup` on the demo report (ip, cidr, entity, text, invalid, scopes, coverage) |
| `splunk/ui/test/browser/search.spec.cjs` (new) | UI | On the demo: `/` focuses the box. `203.0.113.150` + Enter opens Investigate with its session, verdict `likely_malicious` and FULL CHAIN. A bad query shows an inline error. "Show in graph" opens scope entity. Then a targeted run from the Data card: the banner is on every tab, learn is disabled, and the canonical sha equals `manifest.target_report`. |
| `splunk/docker/page_e2e.cjs` | UI | `TARGET=203.0.113.150` (on by default) after the main flow: Data → Analyse one IP over the live window. Assert the banner and FULL CHAIN on Campaigns. Export the canonical report, which must be byte-equal to `report_target_py.json` (Python `ir run --target-ip` on the rows of `ir fetch --target-ip`). The targeted SPL rows must equal, as a multiset, `target_row_keep` applied to the projected synthetic rows. Record SPL and browser times, targeted against full, in `RESULTS.md`. |

`ir.vectors()["target"]` = `{"parse": [[items, {cidrs, query, errors}], ...], "spl": [[cidrs,
{terms, where, web, census}], ...], "keep_row": [[row, cidrs, bool], ...]}`.

### 22.10 Evidence (prototype on the docker IR, 2026-12-18)

A view-level filter was patched into `parallel._emit_views`. Baseline: the e2e baseline IR. Live
window: 2026-12-14 to 15 (55 910 records).

* **Row reduction.** With the T3/T4/T5 fetch (web rows that name the IP, plus every
  extra-source row), the records fell to 3 215 for 203.0.113.150 (5.8%). Detect took 0.28 s
  instead of 3.0 s.
* **Session-level results matched the full run.** For 203.0.113.150, 198.51.100.160,
  198.51.100.23, 203.0.113.88, 192.0.2.150 and 91.200.15.27, the targeted anomalies had the
  same nn score, verdict, risk, signals and patterns as the full run. Dropping the fronted App
  Service rows changed nothing.
* **What differed was the population-dependent part, as T6 predicts:**
  * 91.200.15.27 lost CLUSTER;
  * 198.51.100.23 lost CAMPAIGN (its campaign spans other scanners);
  * archetype status (`drift_down` became `stable`, hence T6 omits it);
  * motif `shared_by`, `related` and the local campaign ids.
* **The ARTEX chain stayed complete.** 203.0.113.150 kept FULL CHAIN with
  `credential_attack/aad_signin/ip`, `foothold/mde_proc/device`, `credential_access/kv/ip`,
  `privilege/aad_audit/ip` and `cloud_recon/graph/ip`.

### 22.11 File ownership (two parallel builders, then the UI builder)

| Builder | Files |
|---|---|
| **PY** | `webprint/target.py` (new); `webprint/parallel.py` (`Plan.target`, emission filter, counters); `webprint/engine.py` (`AggRun.target`, `aggs_from_paths`/`aggs_from_records` `target=`, agg-file filter, the `detect` semantics of 22.4, `report.target`); `webprint/patternrun.py` (skip populations and emerging, no `status`); `webprint/ir.py` (macro split, `webprint_target_ips`, `TARGET_IP_FIELDS`, `target_terms`/`target_where`/`target_web_search`/`target_census_search`/`target_row_keep`, `run(target=)`, `fetch(target=)`, the `run`/`fetch --target-ip` options, vectors, the demo target report); `webprint/cli.py` (`detect --target-ip`); `splunk/app/webprint/default/macros.conf` (regenerated); `tests/**` except the targeted case in `test_js_parity.py`; `tests/fixtures/ir/vectors.json`; `docs/demo/data/*` (regenerated); `DESIGN.md` section 24; the CLI parts of `README.md` |
| **JS** | `splunk/ui/src/engine/target.js` (new); `engine/plan.js`, `engine/pipeline.js`, `engine/patternrun.js`, `engine/run.js`, `engine/index.js` (`detect`/`planIr`/`runs` arguments, no settle when targeted); `splunk/ui/src/ingest/spl.js`, `ingest/plan.js`, `ingest/splunk.js`, `ingest/collect.js`; `splunk/ui/tools/parity_dump.mjs`; `splunk/ui/test/target.test.mjs`, `ingest.test.mjs`, `engine.test.mjs`; the targeted case in `tests/test_js_parity.py`; `splunk/PARITY.md` |
| **UI** (after JS) | `splunk/ui/src/ui/**` (`app.jsx`, `views/investigate.jsx` new, `views/data.jsx`, `views/overview.jsx`, `views/patterns.jsx`, `components/TargetBanner.jsx` new, `model/report.js` `lookup` + `summary().target`, `model/lookup.js` new, `model/api.js`, `labels.js`, `env.js`, `style.css`); the one line adding `"lookup"` to `VIEW_METHODS` in `engine/index.js`; `splunk/ui/test/ui.test.mjs`; `splunk/ui/test/browser/search.spec.cjs`; `splunk/docker/page_e2e.cjs` (targeted step); `splunk/README.md` (user docs); `splunk/DESIGN.md` as-built notes |

PY and JS start together. The shared contract is everything in 22.2 to 22.7 and the `vectors.json`
format. JS can start from the section text and switch to the generated vectors when PY lands them.
The UI builder needs the JS `detect`/`planIr` arguments and `target.js`; until they land, it can
build search against the demo report alone.
