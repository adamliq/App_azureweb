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
| D8 | Large windows are pulled in **time slices** (default one hour, sized from a census). Each slice is a checkpoint. A baseline larger than the row budget is built from a **sampled window plan** (whole time blocks, never sampled events) and grown with `learn`. | Bounded memory and transfer; blocks are at least the idle gap apart, so no session spans two blocks (a session running past a block's edge is cut there, the same in both engines), so parity is unaffected. |
| D9 | One page bundle serves Splunk, the GitHub Pages demo and the local test harness; only the **source** differs (Splunk REST, static IR files, uploaded files). | The demo then runs the real engine, and the tests drive the same code. |
| D10 | AppInspect `cloud` and `private_victoria` tags are a **hard release gate**: 0 error, 0 failure, 0 future_failure; every warning fixed or justified in `splunk/APPINSPECT.md`. | Orchestrator decision 7. |
| D11 | Never ship `eval`, `new Function`, string timers, `blob:`/`data:` scripts, remote `import()`, or external URLs. Workers start only from the app's own `engine.worker.mjs`. The WASM module is embedded as base64 inside `engine.host.mjs` and compiled at run time (the AV gate pins it by sha256, 15.3). | Splunk Cloud vetting, fortiprint's `check_package` rules, and strict-CSP proxies. |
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
| A long baseline (weeks at 100M records a day) | A **sampled window plan** (section 7.4): whole blocks of 6 to 24 h, spread over weekdays and hours, chosen deterministically to fit a row budget (default 1M rows since the browser measurements of PERFORMANCE.md; 20M was the original figure), then grown by `detect --learn` runs. No session spans two blocks (one running past a block's edge is cut there, as the Python engine cuts it), so the Python engine on the same IR gives the same result. |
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

* **Slice size**: from the census, slices hold about `slice_rows` rows (default 1 000 000 for a
  baseline, 100 000 for a live window: `liveSliceRows`; never less than 5 minutes or more than
  24 h), aligned to the hour. Rows are counted after k. A slice's rows are filtered to its own
  window when parsed, so the slice size never changes a report (the end-tag counter
  `cisa_slices_on` leaves parse_stats); smaller slices fetch more pad rows.
* **Streaming collect** (PERFORMANCE.md "Memory guard", O4): each fetched chunk is kept as bytes
  until its slice and every slice before it are complete, then decoded and parsed, in plan order
  (the order of the buffered path). A retried slice drops its chunks before any is parsed. A
  worker whose finished slice waits for an earlier one stops fetching while more than 256 MB is
  held. 0.1.9: the **head-of-line slice** (the earliest in plan order not yet handed on) streams
  instead: its chunks are parsed as they arrive, after those it got while an earlier slice was
  open. Its first streamed chunk takes a checkpoint of MAP (`PlanBuilder.checkpoint`: the
  shuffle's list lengths, the record count, the counters; and the IR diagnostics); a retry,
  re-queue, split or expiry of the slice restores it before the slice runs again, so no record is
  parsed twice (`collect({rollback})`, `runPlan`'s head key, tests in `stream_collect.test.mjs`
  and `jobs.test.mjs`).
* **Compact records** (0.1.9, `engine/compact.js`, PERFORMANCE.md "Compact records"): between
  MAP and REDUCE the records live in typed arrays (a `RecStore` of tagged u32 words: a presence
  mask and the non-default values of a WebRequest, strings interned in a sharded `StrTab` or
  kept by reference) and the shuffle (`CShuffle`) keeps columns per destination. JOIN and REDUCE
  get the same tuples in the same order (decoded records are fresh objects with the same keys
  and values); intern ids never order anything (the strings are compared). The join store is
  dropped after JOIN and the shuffle after REDUCE. No output changes.
* **Sliced baseline build** (0.1.9, `engine/sliced.js`, PERFORMANCE.md "The sliced baseline
  build"): a Splunk baseline plan is cut on the 6 h UTC grid (`cellPlan`; a cell with more than
  1.5M planned rows is split into sub-cells by the census alone, never by the budget; a sampled
  tile plan gives each cell its tiles' pieces). The slices come in cell order, and each cell is
  MAPped, JOINed and sessionized by its own `CellBuilder`: join groups whose newest record is
  within J = max(600, join_ttl + 60) s of the cell end, the b-join's open facts and pending
  requests, and the sessions that may still grow are carried into the next cell; the rest is
  kept as an encoded partial (`treecodec`, in memory in stage B). A finalize tail merges the
  partials in the one-shot's order. A join reference that recurs after its group was joined
  (the join-span guard) rebuilds from the cell that closed it with the key kept open (at most 3
  restarts and 64 keys); beyond that, or when an open key would pin the carry (R6), the one-shot
  builds the same plan (warning `join_span_oneshot`). The result is the one-shot's, byte for
  byte. Live windows, appends and IR files build in one piece.
* **Stored cells, resume and reuse** (0.1.9 stage C, `engine/partials.js`): where the storage
  rung is OPFS, each cell's partial and carry are written to
  `webprint/1/u-<hash>/blcache/<baseline>/` (`c/<key>.<carry-in sig>.wpp`, `k/...wpk`: magic,
  format, a JSON header of numbers and hex with a sha256 per block, then the treecodec blocks;
  `<file>.tmp` renamed, then `manifest.json` through `manifest.json.tmp`). The key is a function of
  the versions, the result settings (`toPyDict`), the partitions and shards, J, the grid, the pad,
  the source (extras, cisa, marks and the digest of the app's `webprint*` macros, read from
  `data/macros` or `configs/conf-macros`) and the cell's own bounds and pieces, never the window.
  A cell is reused when an entry with its key and census signature (the hourly web and extras
  counts and the 900 s counts of the hours meeting the pad-widened cell) has the carry in the
  build has, is sealed (fetched at least pad + 2 h after the cell's end) or was written by this
  build's job, and none of its carried groups was closed before it; a day-start cell also stores
  a "fresh" variant (an empty carry in) so the next day's window reuses it; a carry that differs
  only in what the heads need is rebased without a fetch. Any failed check is a miss: the cell is
  fetched (counted). A build is a job (`compute/jobs.js`: `plan`, `cell:i`, `flush`, `finalize`,
  its plan in `plan.json`); a stopped or killed build resumes from its stored plan and cells
  (`buildBaseline {resumeJob}`; the census is not run again). Entries live 48 h from their last
  use (Settings 0-336 h; 0 keeps them only to resume, at most 24 h) and at most the window plus
  that from when they were built; the sweep runs at init, hourly and on a Settings change, skips
  a baseline another tab holds (Web Locks), and removes orphans. Before a write the origin's usage
  is kept within 0.8 of the quota less 64 MiB (expired entries, then other baselines' caches least
  recently used first, then this cache's unused entries); still short, the rest of the build is
  kept in memory (`cache_full`). Without OPFS (IndexedDB or memory rung, plain HTTP) the cells
  are kept in memory for the one build (D3). Delete baseline, `clear {scope: "blcache"}` and Clear
  my data remove them. The macros unreadable (`cache_off_macros`): the cells serve only this
  build. The Row budget maximum of a sliced build is min(6 000 000, 90 % of the sliced model's
  rows) and its default sample target min(that, 3 000 000) (D6, D7); a build whose cells show
  fewer rows per session than the model re-plans once between 10 % and 25 % of the cells
  (`sessions_replan`), and the merge is checked with the real session count (`mem_finalize`).
  A join-span fallback whose one-shot would not fit is planned again within the one-shot's
  maximum (`join_span_resampled`).
* **The sliced build in the UI** (0.1.9 stage E, `ui/model/sliced.js`, `test/sliced_ui.test.mjs`,
  `test/browser/sliced.spec.cjs`): Plan adds the slice sentence from the engine's
  `cachePreview` (how many of the planned cells this browser holds, predicted as the build
  would, and the rows still to fetch; "This browser cannot keep slices" without OPFS, naming
  HTTPS on a plain-HTTP origin); the Row budget hint states the sliced maximum and the exact /
  sampled rule; the default Build window starts at 00:00 UTC seven days ago. The job panel adds
  `build-cells` ("Slice 12 of 28 (6 h, UTC) · 16 from this browser · 4 fetched"; its fetch line
  then says "Search i of n") and, in Details, `build-cache` (the carry, the cache size and
  lifetime). The Baseline card offers `baseline-resume` (Resume, Build again past 24 h, Load from
  stored slices for a finished build whose State is not in the tab, or "being built in another
  tab" when its lock is held, R19), the current baseline's "Built exactly from N slices (M
  reused)", and the saved-baselines table's Slice cache column with Clear cache and Delete (a
  confirmation dialog). Settings holds the lifetime (`webprint:blCacheTtlH`, a number), Clear all
  and the OPFS line. Every line is built from numbers, fixed words and the checked baseline name.
* **Budget**: `budgetRows` (default 1 000 000 for a baseline, unlimited for live; lowered from
  20 000 000 after the measurements in PERFORMANCE.md "Sizing"). When the
  window holds more, the planner chooses **blocks**: whole periods of `block_hours` (default 12),
  separated by gaps of at least `idle_gap` (so no session spans two blocks), chosen by a seeded
  stratified rule (every weekday and both halves of the day represented, newest first) until the
  budget is filled. The plan (block list) is saved in the baseline's state metadata and shown in
  the Data view. **Superseded for baselines in 0.1.8** (section 30): the baseline Row budget is
  checked against the memory model first (exact when it fits), blocks are UTC tiles of 12 h
  down to 15 min over 14 weekday x half-day strata, a sample below the minimum fraction is
  refused, and slices are sized from the Splunk role quota.
* The plan is deterministic for the same census and settings, and the Python side receives the
  same blocks as windows (`ir.run --baseline-window` accepts a list), so sampling never breaks
  parity.
* **k probe**: the census counts Event Hub events, the IR search mvexpands their records.
  `SplunkSource.plan()` first measures k = records/event on 2 000 events (`kProbeSearch`) and
  plans with `rowsPerEvent = k` (`plan.kProbe`, `plan.fetchEstRows` with the slice pads). A
  failed probe warns `k_probe` and plans with k = 1.
* **Live limit**: `limitRows` (default 750 000, `budgetLive`) is a live plan's ceiling of live
  rows, the web rows plus the extras of a targeted or live run (`planLiveRows`). `collect()`
  asks the preflight before any fetch; over the limit or the device budget it throws a
  `MemoryGuardError` (`detail.code` "over_limit" or "over_budget") unless the job carries
  `allow: "override"`. The watchdog stops a run that outgrows its estimate (PERFORMANCE.md
  "Memory guard"). Neither changes a report that completes.
* **Opt-in sampled live** (`allow: "sample"`, never by default): a live window over the limit
  can be analysed as whole time blocks within `budgetRows` (the Data view's "Analyse a sample";
  `makePlan` then records `budgetRows` in the plan, additively; a sampled live plan without
  `allow: "sample"` is refused, and a targeted run is never sampled). Rows are still kept by
  their slice's own window, so the run is the Python CLI's
  `ir run --live-window "a1,b1;a2,b2" --live-budget-rows N` over the same slice files, byte for
  byte (`tests/test_js_parity.py::test_sampled_live_identical`). The report then carries
  `sampling: {live: {blocks: [[start, end], ...], budget_rows}}` (an additive key; never
  present otherwise) and every view shows the "Sampled" banner.
* **Split** (`splitWindows`, the Data view's "Run in N parts"): consecutive whole-hour windows
  of at most 90% of what fits, each its own Analyse with `learn: false`; earlier parts are moved
  to the run store below, or each report is downloaded when this browser has no storage.
* **Run store** (`engine/runspill.js`): a run released before an Analyse (keep one, or two after
  it) is written, gzip-compressed, to the origin-private file system
  (`runs/t<time>-<rand>/run-N.wprun.gz`, one folder per tab, folders older than 24 h removed at
  boot) when at least 256 MB is free, and read back when it is opened. The encoding is a
  line-framed JSON with tags for what JSON loses (Maps, Sets, typed arrays, NaN and -0,
  undefined, BigInt, Python floats, shared references), so a reloaded run's exports are the
  same bytes. A run that cannot be written is released as before (`RunReleased`).
* **Without detail**: the Data view offers "Analyse without per-session detail" (`detail:
  false`, the CLI's `ir run --no-detail`) when only the kept results do not fit.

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

Every task checks an abort flag between batches of 4 096 items. Progress events are emitted
at most 4 times a second; since progress v2 (8.4) they are snapshots of the whole job, and
`{job, stage, done, total}` (v1) is only sent by `testJob`. A stage's output is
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

### 8.4 Live job details (progress v2)

A running job (build a baseline, analyse, analyse one IP, estimate, tune, the demo) shows what
it is doing in the job panel: every stage of the job, the current stage with done / total,
rate and an ETA, the Splunk search job, the compute rung, warnings, running counts, and a
summary that stays after the end. Progress is a **side channel only**: nothing it computes is
read back by the engine or enters a report, a state, a canonical export or a digest (test T1 in
`test/progress.test.mjs` runs the demo flows with progress on, with a jittery clock, and off, and
compares the canonical sha256 and the baseline).

**Event (engine → page).** `{type: "progress", v: 2, job, op, seq, t, status, params, stages,
cur, counts, compute, warn, summary}`, posted on the existing event path:

* `job` is the RPC call id (`serveEngine` and the page-thread rung pass it as `x.id`);
  `engine-client.js` calls only `pending.get(ev.job).onProgress`, never another call's. The page
  registers each job's sink on its `AbortSignal` (`model/api.js progressSinks`), so every engine
  call made with that signal reports to that job.
* `seq` rises per job (a stale one is ignored); `t` is seconds since the job started (the only
  timestamps, and they live only in events); `status` is running, done, failed or cancelled.
* `params` (first and last event): built from the RPC arguments only (`jobParams`): source,
  window, mode, baseline name, files count, target, `baseline: used | none`, learn, detail,
  context, row budget. Never a token, URL or file contents.
* `stages`: the plan of the job (`planStages`), each `{id, state: pending | current | done |
  skipped | failed | cancelled, secs, n, unit, why}`; a stage that does not apply is `skipped`
  with its reason (`targeted`, `no baseline`); optional stages (extras, queue) are inserted
  when they happen; at a successful end a planned stage that never ran is `skipped`, `not
  needed`.
* `cur`: `{id, detail (≤ 80 chars), done, total, totalKind: exact | estimate, unit, rate, eta,
  sub}`; `sub` carries `slices: [done, total]`, `bytes`, `pages`, `mode` and `splunk: {sid,
  state, pct, events, results}` while fetching.
* `counts`: job-wide running totals that are known (rowsFetched, bytesFetched, records,
  sessions, fingerprints, embedded, flagged, classified, patterns, campaigns, addresses).
* `compute`: `{rung, kernel, P, fellBack}`; a lost GPU during a job adds `gpu_lost`.
* `warn`: deduplicated by code and key, a repeat counts `n` (≤ 20): `sampled`, `over_budget`,
  `retry`, `split`, `fallback` (export → search jobs), `truncated` (report_max_anomalies),
  `gpu_lost`, `k_probe`, `estimate_revised`, `runs_released` (earlier runs moved to this
  browser's storage, or released). A split Analyse is one job with a phase per part
  ("Part i of n"). Warn texts hold no addresses.
* `summary` (terminal): `{status, secs, failedStage, error: {name, message, stage, items},
  stages: [[id, secs, n, unit]], counts, warn, outcome}`; the outcome holds counts read from the
  finished result (sessions, anomalies, flagged, runId, `baseline`; version for a baseline).

**Stage catalog.** `src/engine/progress.js STAGES` (id, label), mirrored by
`webprint/progress.py STAGES` and checked through `generated/vectors.json "progress"`: queue,
read, context, plan, fetch, ingest, parse, map, join, extras, reduce, cross, fingerprint, embed,
store, neighbours, clusters, patterns, classify, ips, results, analyst, attach, tune, save,
lock, export, import, verify, restore. Plans: a baseline from Splunk is `plan? fetch parse map
join reduce cross fingerprint embed store patterns`, from files `ingest map …`; analyse adds
`neighbours clusters patterns classify ips results analyst` (and `context … attach` with live
Splunk context); a targeted run lists clusters as skipped (`targeted`); a run **without a
baseline** lists neighbours and clusters as skipped (`no baseline`) and never saves. The
`classify` stage counts the flagged sessions classified (total = flagged), then tallies every
session.

**Tracker** (`Tracker` in progress.js). `stage()` closes the current stage and sends a snapshot
at once; `set()`/`add()`/`count()` only change fields; `tick()` is a cancellation checkpoint that
sends at most one snapshot per 250 ms; `pulse()` does the same without the checkpoint (pool and
Splunk callbacks); forced snapshots (stage, warning, end) are merged within 50 ms; `end()` is
idempotent. Hot loops report every 1 024 items or once per shard, partition or chunk; after the
pattern pass of a detect (which may change the state) the steps are quiet, so a cancel never
leaves a half-changed state. A snapshot stays ≤ 2 KB (older warnings lose their text first).
`NULL_TRACKER` and the default no-op `step` make library use free.

**Totals and ETA are never invented.** A total is exact (shards, partitions, sessions, slices,
searches, folds) or an estimate (the plan's `estRows` while fetching; fetched rows while
parsing). The rate is an EWMA (α 0.3) shown after two samples a second apart. The ETA of the
current stage only (no job ETA) is shown when the total is known, at least 5 % is done, the
stage has run 3 s and is not finished: `(total − done) / min(ewma, average)`, rounded up to 5 s,
or to whole minutes from one minute; an estimate shows "(estimate)", and past it "more than the
estimated N rows" with no ETA. `etaSecs` (JS) and `eta_secs` (Python) are checked on the same
vectors.

**Panel** (`components/Progress.jsx`, words in `ui/jobs.js`). Title (`Building baseline "x"`,
`Analysing 203.0.113.7 (no baseline)`, `Demo: analysing …`), elapsed time, Cancel; a params line;
the bar of the current stage (indeterminate without a total); the stage label and "Step n of m"
(demo runs: "Phase n of m · step k of l"); the counts line (never blank); the rate / ETA line;
the latest warning; Details (persisted in `localStorage wp.jobPanel.expanded`): every stage with
its time and count, skipped ones with their reason, the demo phases with their engine stages
indented, the Splunk search job, the compute rung, all warnings, the counts. A finished job keeps
its summary ("Done in 41 s · 5,120 sessions · 12 flagged …"; seconds rounded down, as the
elapsed clock; a run without a baseline and 0 flagged says "0 flagged (no baseline: only a strong
attack match flags a session)", never that no pattern matched, with "All N sessions are listed in
Investigate" as a link on its own line; "Cancelled during Fetching from Splunk after 12 s";
"Failed during …" with the error items) until × or the next job; the last 10 are kept; × puts
the focus back on the control that started the job (or the tab panel). Cancel aborts only its
own job ("Cancelling…", then the summary): a job whose function takes the signal passes it to
each of its engine calls and never sends cancel-all, even in a page phase with no engine call
yet; only a job that ignores the signal (bench, graph) falls back to cancel-all. Once `detect()`
has changed the state (learned sessions, the pattern pass), the later steps (analyst, attach)
are quiet: no cancellation point, so a late cancel lets the run finish and be stored. The params
carry the target as validated CIDRs only (a single address without /32 or /128; `[]` when an
item is invalid), never the text as typed (`targetParams`, Python `target_params`). "+1 running"
switches between jobs and the end of one never hides the other. Stage changes and warnings go to the Data view's
Engine log. Accessibility: `role="region"`, one polite live region that speaks stage changes,
first warnings and the end, at most 3 times a second; `role="progressbar"` with values (or
`aria-valuetext="Working"`); fixed line heights, tabular numbers and reserved lines, so ticks
never shift the layout; the panel grows upwards; `prefers-reduced-motion` gives a static bar;
the header's 24 px buttons and their focus ring are never clipped; in forced colours the track has
a CanvasText border and the bar is Highlight.
The page re-renders at most every 250 ms, and a 1 s timer runs only while a job runs. The
Splunk context post-pass is a background job (`op: ctxPostpass`) shown in the Threat IPs chip.

**Compatibility.** An event without `v` (v1) is mapped onto the current stage of the newest
running job. The Python CLI writes the same snapshot fields after `WEBPRINT_PROGRESS` on stderr
(`"v": 2`, `unit`, `total_kind`, `eta`, `params`, `skipped`, `warn`, `counts`, and `status` and
`summary` on the last line), with `--progress` or when stderr is a terminal (`--no-progress`
turns it off); `python -m webprint.ir run --progress` too. stdout and every file written are the
same bytes either way (`tests/test_progress.py`). AppInspect: no new endpoint, worker, `eval`,
inline script or REST call; the new CSS is in `style.css`.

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

The JS heap is estimated separately (`engine/memmodel.js`, `memEstimate`: `{est, budget,
verdict, spill, detailOff}`), from the plan's rows and the expected sessions; PERFORMANCE.md
"Memory guard" has the constants and their calibration. The views draw at most
`VIEW_CAPS` (`ui/model/report.js`: 50 000 map points, 50 000 timeline points, 20 000 graph
nodes; every anomaly first, then the smallest FNV-1a of the session id) and say "n of N shown";
a paged table keeps at most 64 pages. A report import is refused above 400 MB of JSON text or
above a fifth of the budget (the gzip trailer gives the size before anything is read).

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
| `exportRun` | job | `{format: "json"|"csv"|"jsonl"|"canonical", as?: "text"|"blob"|"sha256"}` (CSV formula-escaped; `as` additive: "blob" streams json, jsonl and canonical into a Blob, "sha256" digests the canonical report in the worker; the bytes are the same as "text", PERFORMANCE.md "Memory guard") |
| `importFiles` | job | IR, raw logs, state tar, report |
| `clear` | quick | `{scope: "runs"|"jobs"|"baseline"|"all"}` |
| `ipsHifi` / `ipsHifiExport` / `ipAiFidelity` | quick (view) | `{allowlisted}` → the High-fidelity selection and summary; `{format: "csv"|"txt"|"lookup", allowlisted}` → `{name, mime, text}` (engine bytes, run id in the name only); `{ip}` → the AI-fidelity reason list (section 28) |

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

Reaction to failures, AI fidelity and High fidelity (section 28) add a line to the Overview's
Classification card, the "Reaction to failures" block to the Anomalies session panel, the AI
fidelity card to Investigate, and the High fidelity preset, Why and AI fidelity columns and the
exports to Threat IPs.

### 13.1 Overview

Tiles: sessions, requests, anomalies by type (OUTLIER / CLUSTER / PATTERN / CAMPAIGN), likely
malicious, clusters, campaigns (new, adaptive, full chain), emerging archetypes. Charts: nn_score
histogram (log count) with the outlier threshold line; timeline scatter (session start × nn_score,
coloured by verdict); top entities by risk; entity × signal heatmap; source coverage badges
(`sources` from the report: the four web categories and the five extra sources, "not connected"
when zero, linking to the README section that explains what each adds).

**Classification card** (DESIGN.md 13.14): the 4 x 7 matrix of attack tier by execution primary
over all sessions (a non-zero cell is a button that opens Anomalies on all sessions filtered to
exactly that cell); tiles "Unknown execution (attack medium or high)", "AI tooling recorded (host
telemetry)" and "Telemetry completeness" (tc bands and the least complete inputs); the unknown
reasons; the series chart (1 min / 15 min / 1 day, attack-tier filter); the caveats. Source
coverage adds the field shares and the "not measurable from these logs" list. A report without
`classify` shows "Classification not in this report (engine < 0.2)".

### 13.2 Anomalies

A virtual table of anomalies (risk, verdict, types, entity, display, start, requests, nn_score,
cluster, top pattern, campaign) with filters (type, verdict, kind, pattern, campaign, text) and a
sticky **session panel**: verdict and risk factors, ATT&CK techniques and catalogue ids,
recommended actions, key signals, the fingerprint text, the edge table (virtual), neighbours
(any / same entity / other entities), matched patterns with because / against / missing,
timing (shape, think time, period, jitter), motifs, stages, the campaign link, related sessions,
"Open raw events in Search" (a Splunk search link built from the entity, the host and the session
times; in the demo it is disabled) and "Copy LLM prompt" (`analyst.build_prompt` output).

Two-axis columns: **Attack** (tier, a basis mark `A` analyst / `S` signals, outcome),
**Execution** (primary and confidence) and **AI** (unconfirmed drawn muted), sortable; filters for
the attack tier (including "medium or high") and execution (including "Unknown only" and
"Mixed"). The session panel opens with the Classification section: the statement, the Attack and
Execution boxes, label cards (groups, because, against, missing inputs, caveat), metric tags,
completeness and a grey "Client claims (not attribution evidence)" box. Investigate's session
table has the Attack and Execution columns and its summary the execution mix, the highest tier
and the statement of the highest-risk session; Threat IPs has Execution, Accounts, 24 h peak and
Resumed; Campaigns has Execution and AI; Assets has "Classification by host" (sessions by attack x
execution, % unknown, mean completeness, AI tooling recorded only from host evidence); Settings
lists the classification thresholds with their basis. Every view is checked in light, dark and
forced colours at 1280, 1440, 1920 and 125% zoom (`test/browser/classify.spec.cjs`).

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
  sign-in, Graph) as stage-coloured markers on the same axis, and stage bands for adaptive-automation
  campaigns.
* **Kill chain** for the selected campaign: the eight stages (`recon` → `cloud_recon`) as a
  stepper with time offsets, each event's evidence text and join kind (`ip`, `device`,
  `identity`, `/24`), FULL CHAIN / partial, the stages not seen, and the sources that would show
  them.
* **Table** of campaigns (status, new, adaptive, patterns, days, sessions, entities, networks,
  success, max risk).

**Threat IPs** (between Campaigns and Graph) has per-IP metrics from `report.ips`: headline
tiles with deltas, the per-bucket series, the top-IP table, attack types (MITRE), targeted
assets, outcomes and engagement. See section 23.

### 13.5 Graph

sigma (WebGL) graph of client → session → route / host / backend, session → WAF rule group,
session → campaign, with node shapes per anomaly type (fortiprint's SDF shapes). ForceAtlas2 and
noverlap run in a pool worker (graphology layouts are pure functions). Scopes: anomalies (the
flagged entities and their other sessions), one entity, one campaign, one cluster. Capped at
`maxNodes` (default 5 000, clamped to 100..20 000 in the model and the input) with anomalies first. With no WebGL2 (GPU-less VDI) the view shows an
adjacency table instead and says why.

**Filtering** (`ui/model/graphfilter.js`, `ReportModel.graph({filter})`, `graphFacets`). Scopes
add "All sessions" (every session, references only). One filter object narrows sessions
(verdict, min risk, type, attack tier with "Medium or higher", execution with unknown always
offered, outcome, AI, CISA, pattern, signal, campaign, cluster, entity kind, start/end overlap)
and their client addresses through `report.ips.rows` (seen before, Splunk context, resource,
layer). `rowPasses` is the one session predicate the Anomalies filter, the graph and the facets
share. Two modes:

* **Instant**: `visible()` over the drawn graph. Sessions pass the mask (their client's address
  filters included); clients, routes, hosts, campaigns and clusters show when a shown session
  reaches them; kind toggles, the neighbourhood of the selection (depth 1-3) and "hide isolated"
  apply after that; a link shows when both ends do. The view sets sigma's `isHidden` (Hide) or a
  custom `isDimmed` (Dim) state with explicit `visibility` styles for nodes and edges: no graph
  attribute writes, no relayout. Hidden nodes are neither drawn nor picked; label placement and
  the selection highlight skip them. O(N + E) per change over typed `attrs` (about 40 B a node,
  -1 = not applicable) and a CSR index (8 B a link direction).
* **"Lay out filtered set"**: the model filters before the sort and the node cap and the render
  worker lays out only that set; the same scope, filter and maxNodes give the same nodes and the
  same seeded layout. The footer says which layout is shown.

The node cap checks for room for a session and its client together, so neither is drawn without
the other, and for a new route and its new host together, so no host is drawn without a link
(with no filter every drawn node shows); refused routes, hosts, campaigns and clusters are counted
(`capped`). The 31 most frequent signals of the drawn sessions have a bit each in `attrs.sig`;
the others share bit 31 and keep their exact lists in a CSR (`sigOPtr`/`sigOIdx` into
`dict.signalsOther`), so a Signal filter matches the same sessions in both modes. The
neighbourhood (depth 1-3) never draws a selection the filter or the kind toggles hide ("Show
only its neighbours" is disabled for it). `clampNodes` gives 100 for numbers below 100 (0 and 0.5
included) and 5 000 only for a value that is not a number. The status line
(`role="status"`, polite) reads "Showing n of N nodes and e of E links · m of S drawn sessions
match · d sessions in scope not drawn (node cap C)." The Table view (Nodes and Links tabs, shown
or every drawn item, CSV through `csvCell`) is always available, is the default under forced
colours and replaces the canvas without WebGL2. The canvas is `role="img"` with a label naming
Find (a combobox over shown labels, at most 20 matches) and the Table view. `#graph?...` carries
the scope, the filters and the view options; every value is validated (strict IPs only, enums,
ranges, code-point caps; `from`/`to` clamped to the report window), unknown keys are ignored and
invalid ones dropped with one notice (a forged `tl` in a graph link counts as one more graph key,
so the link still gives one notice). Min risk is the analyst risk score, 0 to 10 (`RISK_MAX`), in
the slider and the hash alike. Log-derived labels never enter the hash except a scope id the
analyst chose. The selection panel adds "Time lapse" for a node of one address (23.14) and "Show
only its neighbours". Checked by `test/graphfilter.test.mjs`, the hash tests in `ui.test.mjs` and
`test/browser/graph_filter.spec.cjs` (presets with counts and "n of N", Hide and Dim in the status
line, a full hash round trip after a reload, forged and out-of-range values dropped with one
notice, the Table view with Enter, Find, a deterministic filtered layout, the time range inputs,
the canvas label, hidden nodes not picked, forced colours).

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
* **IP allow-list files** (section 27): a dropped `.csv`, `.txt` or `.json` whose name matches
  `(allow|white)[-_. ]?list` opens the allow-list import preview instead of being read as IR
  content or a report; nothing is applied until the preview's Apply.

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
* **Splunk context** (section 26): the probe table (ES version, macro plan and TERM check,
  `ip_intel` variant and attributes, readable indexes, the effective earliest per source) with
  "Check now", the settings form (`DESIGN.md` 28.7) and the guard explanation. Outside Splunk
  Web the card is read-only.
* **IP allow-list** (section 27): the entries with reason, expiry (against the open run's
  window end) and findings hidden; add, edit, remove, clear; Import... / Paste... through the
  preview (Merge or Replace); Export CSV, text or JSON. Kept in the engine storage
  (`settings/allowlist.json`), never in `localStorage`, and not part of the config JSON.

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
description = Fingerprints web sessions from Azure Front Door, WAF, API Management and App Service logs (Event Hub) in your browser, finds outliers, clusters, known attack patterns, campaigns and kill chains, with separate attack-confidence and execution (scripted / adaptive automation) assessments. Splunk Cloud / Splunk Enterprise 10.4+ over HTTPS.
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
  and absolute URLs other than documentation and XML namespace URIs, and on any finding of the
  antivirus-trigger gate (`tools/av_scan.mjs`, 15.3) in the minified bundles.
* Both bundles open with a banner comment (app, version, the file's role, the build script; no
  URL).
* The CISA tables (`src/engine/generated/cisa_<prefix>.json`) are imported in the wp-r18-v1
  encoding (24.1) and decoded at run time by `engine/r18.js`, so no indicator value is in a
  bundle in plaintext.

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
| Antivirus | `tools/av_scan.mjs` (also `npm run avscan [-- file.spl]`): no CISA plaintext (indicator values and needles of 6+ characters, rule title and description, ipset and egress entries) outside the `webprint_cisa_core/web/extras` stanzas of `macros.conf` (the rule title is allowed in `THIRD-PARTY-NOTICES.txt`); no curated trigger (EICAR, AMSI/ETW bypass names, the LSASS credential dumping tool family, PowerShell cradles and encoded command lines, certutil downloads, the JNDI lookup prefix, webshell bodies, reverse shells, miner markers, DDE / CSV formula payloads, base64 PE/ELF/gzip/zip headers); no base64 run of 1000+ characters or base64 WebAssembly other than the inline kernel, pinned by sha256 (APPINSPECT.md "AV / Defender hygiene") |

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
| `hifi.spec.cjs` | 28 | the High fidelity preset (note, Why and AI fidelity columns), the three downloads byte-equal to the Python CLI's, the AI-fidelity card of 198.51.100.160 and 203.0.113.150, the session panel's reaction lines, the Overview link, keyboard-only use, zero qualifying rows, light / dark / forced colours at 1280–1920 and 125 %, contrast, no address in toasts or `localStorage` (section 28.5) |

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
    `manifest.report.canonical_sha256`. B must provide that format. The digest is made in the
    worker (`as: "sha256"`, over the streamed canonical text), so only the hex string comes back
    to the page; an engine without it returns the text and the page digests it.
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
only that address (or range) over any window, against the existing baseline or, with "Use
baseline" off, without one (22.12). SPL filters first,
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
              "distributed", "origin_join"],
  "baseline": "used",
  "without_baseline": []
}
```

| Field | Value |
|---|---|
| `window` | the requested analysis window (`ir.run`'s `live_window`, JS `runIr`'s `liveWindow`, the Splunk plan's `[earliest, latest]`), formatted with `engine._iso`; `null` when the run read files with no window |
| `requests`, `other_requests`, `claimed_requests` | the 22.5 counters, 0 when absent |
| `sessions` | the number of targeted sessions |
| `nets` | the sorted entities of the `net:` sessions that were kept |
| `not_evaluated`, `partial` | the module constants, in their order |
| `baseline` | `"used"`, or `"none"` for a run without a baseline (22.12). Always emitted; a reader treats a missing key (a run saved before it) as `"used"` |
| `without_baseline` | `[]`, or `WITHOUT_BASELINE` in its order when `baseline` is `"none"` |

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
| `detect` | adds `target?: {ips: string[]}` and a top-level `baseline?: boolean` (default `true`; 22.12) to `{files?, plan?, learn?, detail?}`. The worker runs `Target.parse(ips, window)` with window `= plan ? [earliest, latest] : null`. A `TargetError` returns `{name: "TargetError", message, detail: {errors}}`. `learn` with a target is an error. The fetch plan gets `target: cidrs`, and the PlanBuilder gets the Target. The result adds `target: report.target`. The run label is `IP <query joined by ", ">`. |
| `planIr` | adds `target?: {ips}` → `SlicePlan.target`, with targeted estimates |
| `runs` | each entry adds `target: {query, cidrs, baseline} \| null` |
| `openRun` | the summary adds `target` |
| `lookup` | a new view query (`VIEW_METHODS` in `engine/index.js` and `VIEW_QUERIES` in `ui/model/api.js`), answered by `ReportModel.lookup` (22.8) |

`runIr({..., target = null, useBaseline = true})` (`engine/run.js`) takes the raw items and window
`liveWindow`. `tools/parity_dump.mjs` takes `--target-ip X` (repeatable), `--live-window a,b` and
`--no-baseline` (22.12).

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
  * "Use baseline" (`data-testid="target-baseline"`, 22.12): checked by default when a baseline
    is loaded; unchecked, disabled and explained when none is loaded (a saved one that is not
    loaded counts as none), and Analyse stays enabled;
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
| without a baseline (22.12) | all | `tests/test_target.py` (cold detect on the estate: no OUTLIER, null nn and `thresholds.outlier`, no novelty signal, no "Very low similarity" factor, null seen-before and campaign `new`, the ARTEX session still PATTERN-flagged, deterministic; CLI `--no-baseline` and its refusals; `ir.run(use_baseline=False)` and `ir run --no-baseline`), `tests/test_engine.py` (guards), `tests/test_ipstats.py` (`compared=False`), `tests/test_js_parity.py` (`test_targeted_no_baseline_identical`, IPv4 and IPv6), `target.test.mjs` (report shape, worker detect with no state and with one loaded, `runDemoTarget({baseline: false})`), `ipstats.test.mjs`, `ui.test.mjs` (banner, labels), `browser/search.spec.cjs` (the toggle, the canonical sha against `manifest.target_report_cold`) |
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

### 22.12 Without a baseline ("Use baseline" off)

"Analyse one IP" can run with no baseline: the address is analysed from the window alone. It is
the answer when no baseline exists yet, when the saved one is not loaded, or when the analyst
wants the window's own evidence without any comparison with past behaviour.

| # | Decision |
|---|---|
| D1 | **A fresh, empty, in-memory state** (`State.cold(cfg)`: empty profiles and store, no pattern state, version 0). No self-baseline from the window: it would be circular, Splunk fetches only the target's rows, and it would add parity surface. Nothing is created, settled or saved. |
| D2 | **Every past comparison is suppressed**, as `null` or "not compared", never a default: OUTLIER, novelty, seen-before, campaign and motif "new". Window-only evidence keeps working: PATTERN (the rules and the declared prototypes, read-only), campaigns and kill chains from the run's own episodes, CISA, classification, assets, context and `threat_ips`. |
| D3 | **Config.** CLI: `--config` and the flags (`make_config`). `ir.run`: `cfg` as given, no tune. Worker: `Config.fromDict(this.cfg.toDict())`, the analyst's current settings (Front Door, trusted proxies), not a baseline's tuned settings. Demo: the manifest's reference config, still inside `stashState` / `restoreState`. |
| D4 | **Flags.** Python `detect(..., baseline=True)`, JS `detect(run, st, {baseline = true})`; CLI `detect --no-baseline` (needs `--target-ip`, never with `--state`; `--state` is required otherwise); `ir.run(use_baseline=True)` and `ir run --no-baseline` (needs `--target-ip`; never with `--baseline`, `--baseline-window`, `--no-tune`, `--tune-out`, `--state` or `--learn`; `--baseline` is required otherwise); the RPC `detect` takes a top-level `baseline: false` (not inside `target`, which may be a string or a list). `baseline=False` needs a target, an empty state and `learn=False`, else ValueError / Error, at every layer. |
| D5 | **Schema, additive.** `TARGET_VERSION` stays 1. `report.target.baseline` (`"used"` \| `"none"`) is always emitted and `report.target.without_baseline` is `[]` or `WITHOUT_BASELINE`. A used-baseline targeted report is byte-identical to before apart from these two keys. |
| D6 | **UI default.** "Use baseline" is checked when a baseline is loaded (`baselineSummary.version > 0`), and otherwise unchecked, disabled and explained, with Analyse enabled. A saved baseline that is not loaded counts as none: before, the card was enabled for it and the worker's `need()` threw. |
| D7 | **Unchanged:** full runs, `watch`, `baseline`, `planIr`, the target grammar and its validation, redaction and the classification rules. |

`WITHOUT_BASELINE` (`target.py`, `target.js`, in this order): `outlier`, `seen_before`, `novelty`,
`rarity`, `origin_bypass`, `motif_novelty`, `extras_novelty`, `learned_prototypes`, `archetype`,
`campaign_history`, `completeness_baseline`.

**What a cold run emits** (and a used-baseline run never does):

* no `OUTLIER` type; `nn_score` `null` on anomalies and results (`nn_session` and
  `own_history_score` are `null` as with any empty store); `thresholds.outlier` `null`;
  `score_distribution` `{}`; every run carries the per-session results (`detail` forced on);
* no novelty pass in `fingerprint_agg(cold=True)` (`new_client`, `novel_*`, `unusual_hour`,
  store-wide rarity); popularity reads are unchanged. Rarity and origin bypass need an
  established store and do not fire on an empty one;
* `campaigns[*].new` and the anomaly's campaign summary `new` are `null`; motifs `baseline` and
  per-session motif `novel` are `null` and the novel-motif list is empty;
* Threat IPs (`ipstats.build(compared=False)`, decided at build time; the partials are unchanged):
  every row's `baseline`, `totals.baseline`, `totals.new_malicious`, `series.new` and
  `compare.*.new` are `null`. `run_case` reads `compared` (default true), so `vectors.json` is
  unchanged;
* completeness keeps `baseline` in `missing`: a true loss of evidence, named in the banner.

**Never "new".** No view says "new" for a cold run: Threat IPs shows a muted "not compared" tag
(title "No baseline was used, so whether this address was seen before is unknown") and "—" on
the "New vs baseline" tile, hides the baseline mix and the "New" filter; Campaigns and the session
panel say "not compared"; Overview shows "n/a" for outliers and the similarity histogram.

**0 flagged is possible.** A targeted run with an empty store marked every session OUTLIER. A
cold run flags only PATTERN (and CAMPAIGN) sessions, so `report.anomalies`, the Threat IPs
`anomalies` counts and the targeted assets (counted over anomalous rows) can all be empty while
`report.results` lists every session. A benign or weak pattern match is listed but not flagged.
The banner says so ("Only a strong attack match (an attack pattern or a threat indicator) flags a
session; a benign or weak pattern match does not, so 0 flagged is possible. All N sessions are
listed in Investigate.") and lists the
`without_baseline` labels (`TARGET_LABELS.without_baseline`) after "No baseline: nothing was
compared with past behaviour". The CLI prints `Targeted (no baseline): <query>: R requests,
flagged k of n sessions (outlier, seen-before and novelty not evaluated)`.

**Knock-on effects of no novelty** (deterministic, the same in both engines): `password_spray`
loses its `new_client` support and the matching counter-evidence (`patterns.py`), and WEB-001
(new client) never fires.

**Worker.** `EngineSession.detect({..., baseline: false})` skips `need()`, scores on a local
`State.cold`, never assigns `this.state` and never settles; `this.state`, `this.cfg` and
`this.tuned` keep their identity. A Splunk context feed goes to the local state's
`cfg.threat_ips`. The run label is `IP <query> (no baseline)`, and `runs` / `openRun` carry
`target.baseline`.

**Demo.** `runDemoTarget(api, base, ips, {baseline: false})` still stashes, applies the reference
config and restores in `finally`; it skips `buildBaseline` and `tune`, and the badge compares
with `manifest.target_report_cold = {query, window, file, canonical_sha256, sessions, anomalies}`
(`report.target_cold.py.json.gz`, from `ir.run(use_baseline=False, target=DEMO_TARGET,
live_window=...)`): "targeted run without a baseline identical to the Python engine". No badge
when the manifest has no `target_report_cold`.

**Parity.** `ir run --no-baseline --target-ip` against `parity_dump.mjs --no-baseline
--target-ip`: canonical reports byte-identical, IPv4 and IPv6 (`tests/test_js_parity.py`).

---

## 23. Threat IPs: per-IP metrics and the Threat IPs tab

A **Threat IPs** tab answers "which client addresses attacked us in this window, how hard, with
what, against which assets, and did the WAF stop them?". Every number comes from the data
submitted to the run: the live window's web and extra-source records, and the baseline state
only for "was this address or its network seen before". There is no history across runs, no
threat intelligence, no ES or SOAR. The engine computes one new report block, `report.ips`,
byte-identical in Python and JS (section 5). The tab and an Investigate card read it. This
section is the shared contract; `DESIGN.md` section 25 is the Python half (module, plumbing,
signatures, cost).

### 23.1 Decisions

| # | Decision | Why |
|---|---|---|
| I1 | **The row key is the resolved client address**: the address of the `ip:` entity (`entity[3:]`, cut at `|` in `ip+ua` mode). It is the address `sessionize.views` chose with the trust rules (`DESIGN.md` 6.1, 7.1). A spoofed X-Forwarded-For value never gets a row. | One definition of "the client", shared with targeting (22.1 T2). |
| I2 | **Only `ip:` sessions feed a row.** `net:`, `key:`, `user:` and `origin:` sessions are other views of the same requests and would count them twice. | A request has at most one `ip:` view (an APIM call joined exactly to its Front Door request is already in that IP's Front Door session). |
| I3 | **Computed in the existing passes, no per-request retention.** Three counters are added to `SessionAgg` (23.3). Per-IP partials are folded in the FPRINT pass of each partition (an IP's sessions all sit in one partition, because `ip:` views group by network). The parent keeps only the rows it reports. The verdict-dependent fields are filled at the end of the analyst (`analyse_all`). | Bounded memory at 1M+ records. Reuses the aggregates. |
| I4 | **Bounded rows, never a silent cap.** Rows: every anomalous IP (up to `IPS_ANOMALOUS_MAX` = 2 000) plus the top `IPS_TOP` = 500 other IPs by requests. Everything else is summed in `other`, and `rows_total`/`rows_kept` say so. | A botnet day can have a million addresses; the tab needs the hostile ones and the heavy hitters. |
| I5 | **Population numbers cover every IP**, not only the kept rows: unique IPs, baseline classes, series, histograms, attribution and aggressiveness counts. They are summed per partition. Verdict-based numbers (likely malicious, malicious blocked, the medians) come from the rows. All anomalous IPs are rows unless I4's cap bites, and then `totals.verdicts_complete` is false. | Honest totals at any size. |
| I6 | **Only strings already in the report, or Azure-generated names.** Hosts are listed only when they answered 2xx/3xx unblocked (`ok_hosts`, which are estate hosts). APIM API names, App Service resource names, origin names, Defender device names, pattern ids and MITRE ids are listed. Other Host values are only counted. There are no paths, user agents, queries or claimed addresses. | The redaction stance of section 20.1: no new attacker-controlled text. |
| I6a | **Splunk context strings (section 26) are Splunk data, shown as text.** Notable titles and rule names, TI descriptions and threat keys come from ES, are sanitised by `build` (code-point caps, bidi and control characters stripped) and rendered only as text nodes; owners are never stored (`unassigned`, `you`, `assigned`); the event id reaches a link only after a strict regex. They live in `report.context`, never in a verdict. | ES content is data, not instructions; no new attacker-controlled markup. |
| I7 | **Low-volume IPs are counted, not rowed.** `ip:` sessions under `min_events_ip` (3) are dropped by the sessionizer today. REDUCE now tallies them per address ("thin", 23.3). IPs seen only in thin sessions count in the totals and series but have no row. Their hostility shows on the `net:` anomalies and campaigns. | On the e2e day, 306 of 1 100 addresses (the distributed 77.8x/185.220 members) have only 1-2 requests each. Leaving them out would understate unique IPs by 28%. |
| I8 | **The tab sits between Campaigns and Graph.** The row click opens Investigate, which gains a Metrics card. | It reads as "who" after "what" (Patterns, Campaigns) and before the drill-down views. |

### 23.2 `report.ips` (shape, version 1)

Later versions are additive: 2 adds the CISA fields (24), 3 the Azure resources and asset
engagement inputs, and **4** (`IPS_VERSION = 4`) adds `ips.timeline`, `caps.timeline` and
`rows[].timeline` / `rows[].timeline_omitted`, the per-IP time lapse of 23.14. Readers never gate
on a version: `ui/model/ips.js` passes it through.

```json
"ips": {
  "version": 1,
  "unit": "hour", "t0": 1797206400.0, "buckets": 24,
  "data": {"waf": true, "signin": true, "defender": true},
  "caps": {"anomalous": 2000, "top": 500},
  "rows_total": 794, "rows_kept": 618,
  "totals": {
    "ips": 1100, "thin_ips": 306, "thin_requests": 432,
    "sessions": 851, "requests": 25101, "bytes_in": 0, "bytes_out": 0,
    "anomalous": 118, "likely_malicious": 73, "suspicious": 3, "benign_anomalous": 42,
    "verdicts_complete": true,
    "baseline": {"returning": 164, "new_in_known_net": 92, "new": 538},
    "new_malicious": 0,
    "blocked_requests": 4778, "blocked_share": 0.1904, "waf_detect": 0,
    "success_after_block": 3256, "ips_success_after_block": 55,
    "malicious_blocked": 28,
    "median_time_to_block_s": 0.0, "median_time_to_detect_s": 2.0,
    "aggressiveness": {"spray": 4, "focused": 790},
    "attribution": {"direct": 24981, "forwarded": 120, "spoofed_claims": 30, "ips_forwarded": 2},
    "direct_to_origin": 1,
    "signins": {"failed": 0, "ok": 0, "ips": 0, "ips_without_web": 0}
  },
  "series": {"ips": [4, 6, "..."], "new": [3, 1, "..."], "requests": [12, 40, "..."],
             "malicious": [0, 1, "..."]},
  "compare": {"basis": "half",
              "previous": {"from": 0, "to": 12, "ips": 168, "new": 0, "requests": 5028, "malicious": 44},
              "current":  {"from": 12, "to": 24, "ips": 652, "new": 0, "requests": 19641, "malicious": 29}},
  "hist": {"duration_edges_s": [60, 600, 3600, 14400, 86400], "duration": [0, 0, 0, 0, 0, 0],
           "requests_edges": [10, 100, 1000, 10000], "requests": [167, 592, 34, 1, 0]},
  "other": {"ips": 482, "sessions": 0, "requests": 0, "bytes_in": 0, "bytes_out": 0,
            "blocked_requests": 0, "anomalous": 0},
  "attack_types": [{"id": "agentic_attack", "ips": 2, "likely_malicious": 2, "sessions": 2,
                    "requests": 1398, "blocked": 126, "failed": 965, "succeeded": 307,
                    "mitre": ["T1059", "T1110", "T1190", "T1505.003", "T1595.002", "T1595.003"]}],
  "assets": [{"kind": "host", "name": "api.contoso-shop.test", "ips": 9, "likely_malicious": 6}],
  "mitre": {"T1190": "Exploit Public-Facing Application", "T1595.002": "Active Scanning: Vulnerability Scanning"},
  "geo": {"asn": [["AS64500", 12, 3]], "country": [["NL", 40, 2]]},
  "rows": [{
    "ip": "203.0.113.150", "net": "203.0.113.0/24",
    "first_seen": 1797238800.0, "last_seen": 1797242986.0,
    "duration_s": 4186.0, "active_s": 4186.0, "days_seen": 1, "buckets": [9, 10],
    "baseline": "new",
    "requests": 801, "sessions": 1, "bytes_in": 948800, "bytes_out": 2013053,
    "status": {"2xx": 249, "3xx": 0, "4xx": 543, "5xx": 9, "none": 0},
    "waf": {"block": 61, "detect": 0, "challenge": 0, "log": 680, "allow": 0},
    "success_after_block": 191,
    "signins": {"failed": 40, "ok": 0},
    "anomalies": 1, "types": ["OUTLIER", "PATTERN", "CAMPAIGN"], "max_severity": 3,
    "verdict": "likely_malicious", "max_risk": 10,
    "attacks": [{"id": "agentic_attack", "sessions": 1, "requests": 801, "blocked": 61,
                 "failed": 491, "succeeded": 249,
                 "mitre": ["T1059", "T1110", "T1190", "T1505.003", "T1595.002", "T1595.003"]}],
    "stages": ["recon", "probe", "credential_attack", "exploit", "foothold", "privilege",
               "credential_access", "cloud_recon"],
    "mitre": ["T1059", "T1087.004", "T1098.001", "T1098.003", "T1110", "T1190", "T1505.003",
              "T1526", "T1555.006", "T1595.002", "T1595.003"],
    "assets": {"hosts": ["api.contoso-shop.test", "contoso-apim.azure-api.net", "portal.contoso-shop.test"],
               "n_hosts": 3, "afd": ["api.contoso-shop.test", "portal.contoso-shop.test"],
               "apim_apis": ["orders"], "app_sites": [], "origins": ["portal-origin.contoso-shop.test"]},
    "direct_to_origin": false,
    "devices": ["web-iis01"], "campaigns": ["K0020"], "full_chain": true,
    "paths": 486, "paths_per_min": 6.97, "aggressiveness": "spray",
    "first_malicious": 1797238814.104742, "time_to_detect_s": 14.105, "time_to_block_s": 345.895,
    "attribution": {"direct": 741, "forwarded": 60, "spoofed_claims": 0, "direct_share": 0.9251}
  }]
}
```

The numbers are from the prototype on the e2e live day (23.9). Values shown as 0 or `"..."`
are placeholders. The `assets` lists of the row (APIM API, origin) are illustrative.

**Presence.** `report.ips` is always present in a detect report, in targeted runs too. With no
`ip:` session and no thin IP, it has `rows: []`, zero totals, `series` arrays of length
`buckets`, `compare: null` and medians `null`. `geo` is present only when `report.enrichment`
is `asn`, `geo` or `asn+geo`; a row's `asn`/`country` keys likewise (23.4). The browser has no
mmdb, so `geo` never appears in a browser run. It appears in a Python report run with an mmdb.

**Types and formatting** (canonical form, section 5.3):

* Counts are ints.
* Times are epoch seconds as floats, unrounded, like anomaly `start`.
* Durations in seconds are `round(x, 3)`.
* Shares are `round(x, 4)`, and `0.0` when the denominator is 0.
* `paths_per_min` is `round(x, 2)`.
* Lists of names are sorted by code point (`cmpStr`) and hold at most 16 entries (`LIST_CAP`).
* `stages` follow `KILL_CHAIN` order.
* `types` follow `OUTLIER, CLUSTER, PATTERN, CAMPAIGN`.
* `null` is used only where this section says so.

**Fields filled by `finish`.** `detect` leaves these as `null`, and `analyse_all` fills them
(23.6):

* per row: `verdict`, `max_risk`;
* in `totals`: `likely_malicious`, `suspicious`, `benign_anomalous`, `new_malicious`,
  `malicious_blocked`, `median_time_to_block_s`, `median_time_to_detect_s`;
* `series.malicious`, `compare.*.malicious`, `attack_types`, `assets`.

### 23.3 Engine inputs: new counters and side outputs

**`SessionAgg`** gains three fields, appended after `origins` in this order:

* `first_block: float = 0.0`: the smallest `ts` of a request with `waf.blocked`; 0.0 when
  there is none.
* `ok_after_block: int = 0`: requests with `200 <= status < 400`, not blocked, and
  `ts >= first_block`, counted when the request is added after a block was already seen
  (processing order).
* `forwarded: int = 0`: in `ip:` sessions only, requests whose address is not the recorded
  peer. The peer is `socket_ip` for `afd`/`waf` and `client_ip` for `apim`/`app`. So it counts
  Front Door requests resolved through a trusted proxy or with no socket IP, and APIM requests
  resolved from the trusted right-most X-Forwarded-For hop. Origin `app` requests joined to a
  Front Door request return early and are not counted.

The three fields ride in `to_dict`, `to_wire` and `from_dict`. `SCHEMA_VERSION` stays 1:
`from_dict` already defaults missing keys, so aggregate files written before this change read
with zeros. The effect on time to block is described in 23.4. `SessionAcc` gains the slots
`fb`, `oab`, `fwd`, `addr` (the address of an `ip:` view, `""` otherwise) and `nblk` (the
number of blocked requests, used only for thin tallies).

**Thin tallies (REDUCE).** `Sessionizer(..., on_drop=fn)` calls `fn(acc)` for each `ip:`
session it drops under `min_events_ip`, only for `purpose="detect"`. The REDUCE task of
partition *p* folds the dropped sessions per address:

```
ThinIp(addr) = [sessions, requests, first, last, bytes_in, bytes_out, blocked, forwarded, active,
                hours, days]
```

`hours` maps each absolute hour `floor(ts/3600)` from `floor(start/3600)` to `floor(last/3600)`
of a thin session to the requests of the thin sessions that **started** in it (0 for an hour a
session only spans); `days` does the same for UTC days `floor(ts/86400)`. Both are written as
sorted `[key, requests]` pairs and keep the `THIN_HOURS_CAP` = 64 smallest hours and the
`THIN_DAYS_CAP` = 400 smallest days. A key evicted by the cap is larger than every key kept
after it, so it never comes back: the kept counts are exact and the result does not depend on
order. An hourly window (at most two UTC days, 48 hours) never reaches the hour cap; a daily
window reads the days, so a low-and-slow address under `min_events_ip` counts on every day it
was active (review: an hours-only tally of 64 hours showed a 7-day address on its first 3 days
and put all of its requests in its first bucket). The task writes the tallies sorted by address next to its aggregate spill
(`AggRun.thin[p]`, aligned with `AggRun.parts`). Aggregate-file input, `aggs_from_records` and
`LivePipeline` have no thin tallies.

**Sign-in tally (X-REDUCE).** `extras.reduce_events(..., signins=None)` adds `fail` and `ok`
of **every** closed `aad_signin` episode, qualifying or not, to `signins[ip]`. The IP is the
episode key after `x:aad_signin|`, and an empty IP is skipped. The parent sums the partitions
into `AggRun.signins`. It keeps the top `SIGNIN_IPS_MAX` = 200 000 IPs by
`(-(fail+ok), ip)`; when it drops any, it sets `parse_stats["ips_signin_truncated"]` to the
number dropped (absent when 0).

**Devices.** `campaigns.join_episodes` puts `"device"` in each joined event dict. It is
internal: `kill_chain` projects events to their existing keys, so the report does not change.
`PatternRun.campaigns` records
`devices_of[cid] = sorted({e.device for e in joined[cid] if e.source == "mde_proc" and e.device})`.

### 23.4 Per-IP formulas

These terms are used below:

* *S(ip)*: the IP's `ip:` sessions in `(start, entity)` order.
* *T(ip)*: its thin tally, or none.
* *F(ip)*: the flagged sessions among *S* (`types` non-empty).
* `bucket(t)`: `floor(t/u) - floor(t0/u)`, clamped to `[0, buckets-1]`. `u` is 3600 or 86400
  (23.5).
* `day(t)`: `floor(t/86400)`.

| Field | Formula and edge cases |
|---|---|
| `ip`, `net` | the address; `subnet_of(ip, net_prefix_v4, net_prefix_v6)` (/24, /64). IPv6 addresses are the text the parsers produce. No other canonicalisation is applied, and an IPv4-mapped form stays distinct. |
| `first_seen`, `last_seen` | min `start`, max `end` over *S* and *T*'s first/last |
| `duration_s` | `round(last_seen - first_seen, 3)` (span, gaps included) |
| `active_s` | `round(Σ_S (end - start) + Σ_T thin durations, 3)`, summed in *S* order |
| `days_seen` | the number of distinct `day()` values in the union of `[day(start), day(end)]` over *S*, plus `floor(h/24)` for each of *T*'s hours *h*. A session that spans midnight counts on both days: its requests are never more than `idle_gap` (30 min) apart and it lasts at most `max_session` (4 h), so every day and hour between its start and end has a request. |
| `buckets` | the sorted union of `bucket(start)..bucket(end)` over *S*, plus `bucket(h*3600)` for *T*'s hours |
| `baseline` | `"returning"` if `state.profiles.get(a.entity)` exists for any *a* in *S* (a profile is the baseline's evidence of the entity). Else `"new_in_known_net"` if `net` is in `known_nets`, the /24 (/64) of every `ip:` profile address, built afresh in each detect run (a live pipeline learns and evicts profiles between polls; a cache keyed on the store's size went stale when both happened). Else `"new"`. In `ip+ua` mode an address seen before only with another UA family reads as not returning (documented). Thin-only IPs are never `returning` (the baseline also drops thin sessions). |
| `requests`, `sessions`, `bytes_in`, `bytes_out` | sums over *S* and *T* (`sessions` counts thin sessions too) |
| `status` | `2xx`, `3xx`, `4xx`, `5xx`, `none` = sums of `s2xx`, `s3xx`, `s4xx`, `s5xx`, `s0` over every edge of every session in *S* (the `OTHER` edge included, so the sums are exact). 1xx is not shown. Thin requests are not in `status`. |
| `waf` | `block` = Σ `edge.waf_blocked` (actual blocks, prevention mode) + *T*.blocked. `detect` = Σ max(0, `waf_actions["block"]` − blocked per session): block rules in **detection** mode. `challenge` = `jschallengeblock + jschallengeissued + jschallenge + redirect`. `log` = `log + anomalyscoring`. `allow` = `allow + jschallengepass + jschallengevalid`. |
| `success_after_block` | Streamed over *S* in order, with `fb` = 0 at first. For a session *a*: if `fb == 0` and `a.first_block > 0`, then `fb = a.first_block` and add `a.ok_after_block`. Else if `fb > 0`, add `ok(a)` (Σ `edge.ok`) when `a.start > fb`, `a.ok_after_block` when `a.first_block > 0`, else 0; then `fb = min(fb, a.first_block)` when that is > 0. Exact in `ip` mode, where an entity's sessions do not overlap. In `ip+ua` mode overlapping sessions can be undercounted. |
| `signins` | `{"failed", "ok"}` from `AggRun.signins[ip]` (zeros when absent); `null` when `report.sources.aad_signin == 0` |
| `anomalies` | `len(F)` (suppressed known scanners included) |
| `types`, `max_severity` | union of `types` over *F*; max `maxsev` over *S* |
| `verdict`, `max_risk` | `finish`: the worst `analysis.verdict` (`likely_malicious` > `suspicious` > `benign`) and the max `analysis.risk_score` over the report's anomalies whose `kind == "ip"` and address is `ip`. `null` when none is in the report: not anomalous, or every anomaly cut by `report_max_anomalies`. |
| `attacks` | For each session in *S* with an attack/abuse match `att = pat[1]` (the first attack/abuse-family match, `patternrun.live_block`), add to `att.id`: `sessions` +1, `requests`, `blocked` (Σ `waf_blocked`), `succeeded` (Σ `edge.ok`), `failed` = requests − blocked − succeeded (≥ 0). Kept: ids that occur on at least one session of *F*. `mitre` is the technique ids of the library definition's `mitre`: the first whitespace-delimited token of each string, sorted, unique. Sorted by `(-requests, id)`. `[]` when the library layer is off. |
| `stages` | `KILL_CHAIN`-ordered union of the keys of each *F* anomaly's `stages` that are in `KILL_CHAIN` (`finish`; web `post` is dropped as in `kill_chain`), and of `kill_chain.stages` of every campaign in `campaigns` |
| `mitre` | sorted union of `attacks[].mitre` and the technique ids of `kill_chain.mitre` of its campaigns |
| `assets.hosts` | the sorted union of `ok_hosts` over *S*, the first 16 |
| `assets.n_hosts` | the distinct Host values over *S* (`hosts` keys), counted up to 256 (`HOSTS_COUNT_CAP`) |
| `assets.afd` | hosts of `afd`/`waf` edges with `ok > 0` |
| `assets.apim_apis` | non-empty `api` of `apim` edges |
| `assets.app_sites` | site names: keys of `direct`, plus the hosts of `app` edges with `ok > 0` as site names (`x.azurewebsites.net` and `x.scm.azurewebsites.net` -> `x`; a custom domain stays as it is), so one site is one name |
| `assets.origins` | union of `origins` |
| `direct_to_origin` | any session with a non-empty `direct` |
| `devices`, `campaigns`, `full_chain` | `campaigns` = sorted `prun.member_of[j]` over *S*. `devices` = union of `prun.devices_of[cid]`. `full_chain` = any campaign's `kill_chain.full_chain`. `[]`/`false` with the campaigns layer off. |
| `paths` | Σ `distinct_routes` over *S* (per-session distinct non-static route templates; a route repeated across sessions counts again) |
| `paths_per_min` | `round(paths / max(active_s/60, 1), 2)`, with `active_s` unrounded |
| `aggressiveness` | `"spray"` when `paths >= 50` and (`paths_per_min >= 10` or `n_hosts >= 3`); else `"focused"`. Many distinct paths fast, or many paths across several hosts, is a scanner or adaptive automated sweep. A few routes hammered (BOLA, stuffing, an origin pull) is focused. |
| `first_malicious` | Only when `anomalies > 0`, else `null`. It is the min of: the first timestamps of the `probe`, `exploit` and `post` motif stages (`a.stages[s][0]`) over *S*; and the IP's first block (`min a.first_block > 0`). A block is itself a probe-stage request (`B`), so with the motifs layer on the first block is never earlier than the first probe. When both are empty (motifs off and no block, or only `recon`-stage evidence such as BOLA or an origin pull), it is the `start` of the earliest session in *F*. |
| `time_to_detect_s` | `round(first_malicious - first_seen, 3)`: how long the IP looked normal |
| `time_to_block_s` | `round(fb_ip - first_malicious, 3)`, with `fb_ip` = min `first_block > 0` over *S*. It is ≥ 0 by construction. `null` when the IP was never blocked, when `first_malicious` is null, or when the IP has blocked requests but every `first_block` is 0.0 (aggregate files from before this change). |
| `attribution` | `direct` = requests − Σ `forwarded`. `forwarded` = Σ `forwarded` (*S* and *T*). `spoofed_claims` = Σ `xff.get("spoofed", 0)` (requests whose header claimed an address the trust rules ignored). `direct_share` = direct / requests. |
| `asn`, `country` | only when enrichment is on: the key with the largest summed count in `asns` / `countries` over *S* (ties: `cmpStr`); `""` when unknown |

### 23.5 Totals, series, compare, histograms, `other`

**Window and unit.** The window is `report.window`: the first and last request of the run,
targeted runs included.

* `n_days = day(end) - day(start) + 1`.
* `unit = "hour"` when `n_days <= 2`, else `"day"`. `u` is 3600 or 86400.
* `t0 = floor(start/u) * u`.
* `buckets = floor(end/u) - floor(start/u) + 1`.
* With no window: `unit: "day"`, `t0: 0.0`, `buckets: 0`.

**Population totals** are summed per partition over every IP, kept or not, including thin-only
IPs:

| Field | Value |
|---|---|
| `ips` | IPs with a regular session, plus thin-only IPs |
| `thin_ips`, `thin_requests` | thin-only IPs and their requests |
| `sessions`, `requests`, `bytes_in`, `bytes_out` | sums |
| `anomalous` | IPs with `anomalies > 0` |
| `baseline` | the three counts |
| `blocked_requests`, `waf_detect` | Σ `waf.block`, Σ `waf.detect` |
| `blocked_share` | `round(blocked_requests / requests, 4)` |
| `success_after_block` | the sum |
| `ips_success_after_block` | the number of IPs with a sum > 0 |
| `aggressiveness` | counts over IPs with a regular session |
| `attribution` | sums, plus `ips_forwarded` (IPs with `forwarded > 0`) |
| `direct_to_origin` | IP count |
| `signins` | `failed` and `ok`: sums over every IP in `AggRun.signins`. `ips`: its size. `ips_without_web`: sign-in IPs with no web request. `null` when `aad_signin == 0`, and `ips_without_web` is `null` in targeted runs, where extras are fetched unfiltered (22.1 T4). |

These do not count as web IPs and never get a row.

**Verdict totals** (`finish`, from the rows):

| Field | Value |
|---|---|
| `likely_malicious`, `suspicious`, `benign_anomalous` | rows by verdict |
| `new_malicious` | likely-malicious rows with `baseline == "new"` |
| `malicious_blocked` | likely-malicious rows with `time_to_block_s` not null |
| `median_time_to_block_s` | the median over those rows |
| `median_time_to_detect_s` | the median over likely-malicious rows |
| `verdicts_complete` | `other.anomalous == 0` and no `anomalies_truncated` |

The **median** is taken over the sorted values: the middle value for an odd count, `(a+b)/2`
for an even count, then `round(x, 3)`. It is `null` for no values.

**Series.** Each is a list of length `buckets`:

* `ips[b]`: IPs whose `buckets` contain `b`;
* `new[b]`: `baseline == "new"` IPs whose first bucket is `b`;
* `requests[b]`: requests of sessions that start in `b`, plus the thin requests of the thin
  sessions that start in `b` (the tally's `hours` for an hourly window, `days` for a daily one;
  requests of keys past the cap, which an hourly window never has, go to the last kept key's
  bucket, so the series always sums to the requests). A session that crosses a bucket edge
  counts in its start bucket;
* `malicious[b]`: likely-malicious rows whose `buckets` contain `b` (`finish`).

**Compare** is `null` when `buckets == 0`. It has two sides, each a half-open bucket range
`[from, to)` with `ips`, `new`, `requests` and `malicious` over that range. The IP counts are
unique per side: an IP counts once if any of its buckets is in the range.

| Window | `basis` | `previous` | `current` |
|---|---|---|---|
| `n_days == 1` | `"half"` | the window's first `h = buckets // 2` hours, `[0, h)` | its last `h` hours, `[buckets-h, buckets)`; the middle hour of an odd count is in neither. With `buckets == 1` compare is `null`. Both sides always hold data: a window inside one half of the clock day (every targeted run, or a run whose data ends before noon) no longer gets an empty side and a "-100%" delta (review ux-targeted-compare-empty-half). |
| `n_days == 2` (hourly) | `"day"` | the first day's hour buckets | the second day's |
| `n_days >= 3` | `"day"` | bucket `buckets-2` | bucket `buckets-1` |

The UI shows the deltas (current − previous) and the percentage change, except in a targeted
run (`report.target.partial` lists `ips_population`: the counts are the targeted addresses',
so a change says nothing) or when a side is empty (`from == to`, reports written before this
rule). A partial last day is
compared as it is; the tile note says "the window ends at HH:MM".

**Histograms** cover IPs with a regular session. Each bucket index is
`bisect_right(edges, value)`:

* `duration` over `duration_s`, with edges 60, 600, 3600, 14400 and 86400 seconds (6 buckets);
* `requests` over requests, with edges 10, 100, 1000 and 10000 (5 buckets).

**`other`** is what is not in `rows`:

* `ips` = `totals.ips - rows_kept` (thin-only IPs included);
* `sessions`, `requests`, `bytes_in`, `bytes_out` and `blocked_requests` are the totals minus
  the rows' sums;
* `anomalous` is the number of anomalous IPs cut by `IPS_ANOMALOUS_MAX`.

**`attack_types`** (`finish`) combines the rows' `attacks` per id: `ips`, `likely_malicious`
(rows with that verdict), and sums of `sessions`, `requests`, `blocked`, `failed` and
`succeeded`, with the union of `mitre`. It is sorted by `(-ips, -requests, id)`.

**`assets`** (`finish`) is over rows with `anomalies > 0`. There is one entry per
`(kind, name)`:

* `host` from `assets.hosts`;
* `api` from `apim_apis`;
* `app` from `app_sites`;
* `origin` from `origins`;
* `device` from `devices`.

Each entry has `ips` and `likely_malicious`. The list is sorted by
`(-likely_malicious, -ips, kind, name)`; the first 25 are kept.

**`mitre`** maps every technique id in the rows (and `attack_types`) to a name. The name is the
text after the id in the library or kill-chain string; when several differ, the shortest wins,
then `cmpStr`. The UI labels its chart axes from this map.

**`geo`** (enrichment on only) gives `asn` and `country` as `[key, ips, likely_malicious]`. The
ten largest by `ips` are kept, ties by key. `likely_malicious` is filled by `finish`.

**Row selection and order.**

1. The parent ranks anomalous IPs by `(-max_severity, -anomalies, -requests, ip)` and keeps
   the first `IPS_ANOMALOUS_MAX`. The ranking needs only the live columns: requests summed from
   the lives.
2. It streams every partition's partial spill once. It keeps the partials of those IPs and a
   heap of the top `IPS_TOP` non-anomalous IPs by `(-requests, ip)`.
3. `detect` writes the rows in `(-anomalies, -requests, ip)` order.
4. `finish` re-sorts them by `(-(max_risk if not null else -1), -anomalies, -requests, ip)`.

Every comparison of addresses and names is by code point (Python `str` order, JS `cmpStr`).

### 23.6 Where each part runs, and cost

| Stage | What | Memory |
|---|---|---|
| MAP/JOIN | nothing new | |
| REDUCE | 3 `SessionAcc` counters; thin tallies on drop | O(1) per session; O(thin addresses) per partition task |
| X-REDUCE | sign-in tally per episode | O(sign-in IPs) per partition |
| FPRINT (per partition, `_detect_part` / the JS part loop) | `IpPart.add(agg, att, known)` for each `ip:` session, after the block's patterns; `IpPart.close(thin, signins, known_nets, window)` writes every per-IP partial to a spill (`ips{p}.run`, marshal tuples, address order) and returns the partition's population sums (totals, series, compare sides, histograms, geo counters) | O(IPs in the partition): about 0.5-1.5 KB an IP in Python, at most 64 sessions' worth of sets |
| parent, after `prun.finish` | rank anomalous IPs from `lives`; stream the spills (step 2 above); build rows from partial + lives + `prun` (`member_of`, `devices_of`, campaign kill chains); `report["ips"]` | O(`IPS_ANOMALOUS_MAX + IPS_TOP`) partials + the bucket arrays |
| `analyse_all` tail | `ipstats.finish(report)` (idempotent) | O(rows) |
| FPRINT `IpAcc.add` / `merge` (23.14) | the time lapse fold: the status / WAF tally of each session by start bucket, at the address's own step | 0 B for a single-bucket address; else about 88 B a key in a Python partial, in the JS fold one packed `Int32Array` an address (11 ints a key, 2 keys at first, doubled), at most about 135 B a session with its headers (`MEM.ipTlKey` 144 B); keys <= min(sessions, 400) |
| parent, `ipstats.build` (23.14) | the per-row timeline of each kept address from its lives (dense arrays of <= 400 buckets, freed after the row); the 40 000 points cap in build order | O(400) per row at a time; the stored points (<= 40 000, about 2.4 MB of JSON at worst) |

**Cost at 1M+ records.** Folding a session costs about as much as one `waf_actions` pass and an
edge sum: small next to fingerprinting. The spill is about 300 bytes an IP. 1M IPs read once
take about 1 s. The parent holds no per-IP state beyond the kept rows. `known_nets` is one pass
over the profile keys (about 1 s per million profiles), cached on the `State`. Its memory is
the distinct networks, not the addresses. Expected overhead: under 5% of detect, which the PY
builder measures with `bench` and records in 25.8 of `DESIGN.md`.

**JS.** The JS engine runs the same folds in its part loop and may keep the partials in a `Map`
instead of a spill, since it already holds every fingerprint. The results must be the same:
same selection, same sums in the same order.

### 23.7 Targeted runs

The rows are the target's addresses: the kept `ip:` sessions, so every address of a /24 target
that had sessions. Thin tallies are filtered like the views. `report.target.partial` gains
`"ips_population"` (appended; the constant changes in `target.py` and `target.js`). The banner
then says "Threat IPs totals cover the targeted addresses only". `totals.signins.ips_without_web`
is `null` (extras are fetched whole). Per-row fields equal the full run's for the same address,
except:

* `baseline`, which is unchanged anyway;
* `campaigns`, `devices` and `full_chain`, which follow the partial campaign linking of 22.4;
* `attacks`, when `batch_popularity` moves a pattern score.

The tests compare them on the six attackers.

The time lapse (23.14) exists in targeted runs too: every target address is a kept row, so each
address of a range target has its own `timeline`, with the same buckets as the full run's for the
same address (the fold and the lives of that address are the same). In a run without a baseline
it is unchanged; only "seen before" is not compared.

### 23.8 Edge cases

| Case | Behaviour |
|---|---|
| IP only in extra sources (sign-ins, KV caller, Graph) | No row. Counted in `totals.signins.ips_without_web`; joined to a campaign only through the kill chain, as now. |
| IPv6 | /64 for `net` and `known_nets`; code-point sort. `2001:db8::1` and `2001:DB8::1` are different texts if a source writes upper case (known gap, as targeting). |
| Spoofed X-Forwarded-For | The row is the resolved address. The claim adds to `attribution.spoofed_claims`, and the claimed address never gets a row or a series count. |
| Session over midnight | It counts in both days' `days_seen`/`buckets`, and its requests count in the start bucket. |
| WAF in detection mode | `waf.block == 0`, `waf.detect > 0`, `time_to_block_s` null. The UI says "WAF in detection mode: nothing was blocked" instead of "0 blocked". |
| No WAF records | `data.waf` false; WAF fields 0; `time_to_block_s` null. Tiles say "no WAF logs". |
| No extras | `data.signin`/`data.defender` false; `signins: null`; `devices: []`. |
| Known scanner | It is anomalous with verdict `benign` (suppressed), so it counts in `benign_anomalous`, not malicious. |
| `report_max_anomalies` cut | Rows keep `anomalies` from the lives, but `verdict` and `max_risk` are `null` for IPs whose every anomaly was cut; `verdicts_complete` false. |
| Analyst = Claude | `finish` uses whatever verdicts the analyst returned. The canonical report compares heuristic runs only (section 5). |
| `LivePipeline` (`watch`) | Per poll. No thin tallies; sign-ins only from the qualifying episodes of the poll. |
| Aggregate files from before the change | `first_block`, `ok_after_block` and `forwarded` are 0. `time_to_block_s` is null, `success_after_block` is 0, and all requests count as direct. |

### 23.9 Evidence (prototype on the docker e2e IR, 2026-12-18)

The prototype is in `/tmp/claude-0/s/345889105001/scratchpad/tips/`:

* `proto.py`: per-IP folds over the engine's live `ip:` aggregates plus the heuristic report;
* `proto2.py`: a per-request reference for `first_block`, `ok_after_block`, attribution and the
  first probe/exploit/post request;
* `proto3.py`: hourly series and halves.

The baseline was built from the e2e baseline IR, the threshold was tuned, and the live day was
2026-12-14 (25 101 web requests from client IPs, 432 of them in thin sessions).

* **Population.** 794 IPs had a regular session. The per-request view sees 1 100, so 306 are
  thin. 118 IPs are anomalous: 73 likely malicious and 3 suspicious. Baseline: 164 returning,
  92 new in a known /24, 538 new. Requests per IP: 167 under 10, 592 at 10-99, 34 at 100-999,
  1 at 1 000 or more. Aggressiveness: 4 spray (203.0.113.150, 198.51.100.160, 198.51.100.23 and
  the known scanner 192.0.2.10) and 790 focused. The WAF blocked 4 778 requests (19%); 3 256
  requests from 55 IPs were answered 2xx/3xx after the IP's first block (status-inferred). Attribution: 24 981 direct, 120
  forwarded (two IPs), 30 spoofed claims.
* **Blocking.** 28 of the 73 likely-malicious IPs were blocked. The median time to block is
  0.0 s: most were blocked on their first malicious request. The two ARTEX IPs were the slow
  ones (257 s and 346 s). The median time to detect is 2.0 s.
* **Halves.** First half (00-12 UTC): 168 IPs, 5 028 requests, 44 malicious. Second half:
  652 IPs, 19 641 requests, 29 malicious. The hourly IP count peaks at 234-235 in hours 12-13
  (the distributed flood and scan).
* **Attackers:**

| IP | Reqs | Baseline | Status 2xx/4xx/5xx | WAF block/log | After block | Sign-ins fail/ok | Pattern | Aggr. | Detect / block |
|---|---|---|---|---|---|---|---|---|---|
| 203.0.113.150 | 801 | new | 249 / 543 / 9 | 61 / 680 | 191 | 40 / 0 | agentic_attack, FULL CHAIN, device web-iis01 | spray (486 paths, 6.97/min, 3 hosts) | +14.1 s / +345.9 s after |
| 198.51.100.160 | 597 | new in known /24 | 58 / 490 / 49 | 65 / 472 | 3 | – | agentic_attack (partial chain) | spray (34.96/min) | +32.4 s / +257.1 s |
| 198.51.100.23 | 400 | new in known /24 | 1 / 399 / 0 | 26 / 374 | 1 | – | vuln_scanner | spray (40.68/min) | 0 / 0 (blocked at once) |
| 203.0.113.88 | 600 | new | 410 / 190 / 0 | 0 / 0 | 0 | – | bola_enumeration (61.5 MB out) | focused (1 path) | 0 (recon only, fallback) / never |
| 192.0.2.150 | 25 | new | 25 / 0 / 0 | no WAF row | 0 | – | origin_bypass, direct to legacy-reports.azurewebsites.net, 13.3 MB out | focused | 0 (fallback) / never |
| 91.200.15.27 | 46 | new | 1 / 44 / 0 (+1 3xx) | 0 / 46 | 0 | – | credential_stuffing | focused | +2.0 s / never (WAF only logged) |

  The sort puts 203.0.113.150, 203.0.113.88, 198.51.100.160 and 198.51.100.23 first (risk
  10, then requests).

### 23.10 The Threat IPs tab (`views/ips.jsx`)

The **High fidelity** preset of the Show control, its Why and AI fidelity columns and its three
exports are described in section 28.

`TABS` gains `["ips", "Threat IPs"]` after `campaigns`, with hash `#ips`. The view uses the
existing shell, `Card`, `Tile`, `Seg`, `VirtualTable`, `Sparkline` and `Chart`, and the colour
roles of `charts.jsx`:

* verdicts: `verdictColor`;
* blocked: `--good`;
* failed: `--baseline-pt`;
* succeeded: `--critical`;
* malicious against everything: `--critical` against `--series-1`;
* baseline classes: `--series-1` (returning), `--series-4` (new in known net), `--series-2`
  (new).

There are no new colours. Under 1 280 px wide every grid collapses to one column.

1. **Headline tiles** (`.wp-tiles`, auto-fit 150 px).

   | Tile | Value | Note |
   |---|---|---|
   | Unique IPs | the total | `+Δ vs previous day` or `vs first half`, and the thin count |
   | Likely malicious | the count | the delta, and suspicious |
   | New vs baseline | new | returning · new in known net |
   | Requests | the total | the delta |
   | WAF blocked | the share | blocked requests, or "no WAF logs" / "detection mode" |
   | Malicious blocked | x/y | |
   | Median time to block | `fmtDur`, or "never" | |
   | Median time to detect | `fmtDur` | |
   | 2xx/3xx after a block | requests | IPs |

   Each delta is a `<span class="wp-delta up|down">` with an arrow and a text label, so it does
   not rely on colour alone. A tile filters the table where that makes sense (likely
   malicious, new, success after block). The tiles use `Seg` filter values; in targeted runs
   they read "targeted addresses".
2. **Over the window** (Card, `.wp-grid cols-3`): three small bar charts
   (`ipSeriesOption`). They show unique IPs, likely-malicious IPs and requests per bucket
   (hour or day), with the compare ranges as a faint `markArea` and the tooltip delta against
   the previous bucket. They stay ECharts bars, not `Sparkline`, so they get axes and
   keyboard-reachable tooltips (`aria-label` summarises the series).
3. **Top IPs** (Card): a `Seg` filter (All · Anomalous · Likely malicious · New · 2xx/3xx after
   a block · Direct to origin), a text filter (address prefix, pattern id or name, MITRE id,
   host, campaign id), the count "N of M IPs shown · K others summarised" (from `rows_total`,
   `rows_kept`, `other`), and a `VirtualTable` (`rowKey = ip`, `fetchPage` from the model,
   sortable) with these columns:

   | Column | Content |
   |---|---|
   | Risk | `Risk` |
   | IP | `EntityCell` with `InvestigateButton` |
   | Verdict | `Verdict` |
   | Reqs | the count |
   | Days | `days_seen` |
   | Baseline | a tag |
   | Assets | `n_hosts`, plus a "direct" tag when `direct_to_origin` |
   | Types (MITRE) | the pattern names with the first MITRE id; the title lists all ids |
   | Time to block | `fmtDur`, "never" or – |
   | Bytes | `fmtBytes(bytes_out)`; the title gives in/out |

   Enter or a click on a row opens Investigate for the address. The Investigate button keeps
   its own tab stop.
4. **Attack types (MITRE)** (`rankedBarsOption`): IPs per attack type, labelled
   "pattern name · T-id", with a click filtering the table.
5. **Targeted assets** (`stackedBarsOption`, new): the top 15 `assets`, likely-malicious IPs
   against other anomalous IPs, with the kind as a prefix label (host, API, site, origin,
   device).
6. **Outcome by attack type** (`outcomeBarsOption`, new): 100% stacked horizontal bars of
   blocked, failed and answered-2xx/3xx (status-inferred) requests per attack type, with the counts in the tooltip and a
   legend with text.
7. **Engagement** (Card, `.wp-grid cols-2`):
   * a duration histogram (`categoryBarsOption`, new: the six labelled buckets `<1 m … ≥1 d`
     for all IPs, with likely-malicious rows overlaid from the rows);
   * the baseline mix (three-segment bar and counts);
   * spray against focused (all IPs and the malicious split);
   * attribution confidence (direct share bar, forwarded IPs, spoofed claims);
   * geo/ASN top 10 (only when `ips.geo` exists).
8. **Notes**: shown under the tiles as `.wp-banner` info, one line each, when they apply:
   * cap notes;
   * "no WAF logs" or "WAF in detection mode";
   * "no Entra sign-in logs";
   * "no Defender logs";
   * thin IPs ("306 IPs with fewer than 3 requests are counted but not listed");
   * `verdicts_complete` false.

**Accessibility and fit.** Every chart has `role="img"` and an `aria-label` summary, plus a
"Show as table" toggle (`<details>` with a plain table) for the attack, asset and outcome
charts. Focus order: tiles, filters, table, charts. The layout must have no horizontal overflow
at 1 280 × 800 and 1 920 × 1 080, at zoom 100% and 125%, in light and dark. The table keeps
`freeze = 2` (Risk, IP).

**Investigate Metrics card** (`components/IpMetrics.jsx`, new; also used by nothing else). When
the query kind is `ip` it appears above Sessions and shows that address's row as a `.wp-kv`
grid:

* first and last seen, duration and active time, days;
* baseline;
* requests, sessions, bytes in and out;
* a status mix bar;
* the WAF counts with success after block;
* sign-ins;
* verdict and risk;
* attacks with MITRE;
* stages;
* assets;
* direct to origin;
* devices;
* campaigns and FULL CHAIN;
* aggressiveness;
* time to detect and time to block;
* attribution;
* geo.

When the query kind is `cidr`, the card shows a compact table of the kept rows in the range.
When the address has no row, it says why: "No requests from this address in the run" or
"Counted but not listed: only anomalous IPs and the top 500 by requests are kept (N others)".

**Model and RPC.** In `ui/model/report.js`, `ReportModel` gains three methods:

* `ips({filter, q, sort, dir, offset, limit})` returns
  `{total, rows, rowsTotal, rowsKept, other}`. It sorts on the row fields with `ip` as the
  final key.
* `ipsSummary()` returns `{version, unit, t0, buckets, data, totals, series, compare, hist,
  attack_types, assets, mitre, geo, target, enrichment}`.
* `ipRow(ip)` returns `{row | null, reason}`.

All three work on imported Python reports and the demo. A report without `ips` (older
reports) shows an Empty state: "This report predates Threat IPs; re-run the analysis". The
methods are added to `VIEW_QUERIES` (`ui/model/api.js`) and `VIEW_METHODS`
(`engine/index.js`, one line).

### 23.11 Tests

| Where | Owner | What |
|---|---|---|
| `tests/test_ipstats.py` (new) | PY | Hand-built aggregates: every 23.4 formula, `success_after_block` across sessions, `first_malicious` fallback, `time_to_block` null cases, buckets over midnight and for a 3-day window (day unit, compare last two days), halves for one day, caps (`IPS_TOP=3`, `IPS_ANOMALOUS_MAX=2` monkeypatched), `other`, thin-only IPs, sign-in-only IPs, `ip+ua` merging. `SessionAcc` counters on synthetic requests (blocked, detection mode, forwarded via Front Door trusted proxy and APIM XFF, spoofed). On the synthetic estate: the 23.9 table for the six attackers; `finish` idempotent; targeted run rows equal the full run's (except 23.7); report without extras/WAF. |
| `tests/test_js_parity.py` | JS | The canonical comparison already covers `report.ips`; add a vector set `ipstats` (partials folded from fixed aggregates) and the `SessionAgg` new fields in the aggregate vectors |
| `splunk/ui/test/ipstats.test.mjs` (new) | JS | The same hand-built cases as Python from `vectors.json.ipstats` |
| `splunk/ui/test/ui.test.mjs` | UI | `ReportModel.ips/ipsSummary/ipRow` on the demo report: filters, sorts, the reason strings, an old report without `ips` |
| `splunk/ui/test/browser/ips.spec.cjs` (new) | UI | Demo: the tab is reachable by keyboard; the tiles show non-zero numbers; the table sorts and filters; 203.0.113.150 is first with FULL CHAIN; a row opens Investigate with the Metrics card; no overflow at 1 280/1 920 × 100/125% light/dark (bounding-box checks as `ui.spec.cjs`); targeted demo run shows the targeted note |
| `splunk/docker/page_e2e.cjs` | UI | after Analyse: open Threat IPs, assert 203.0.113.150 row (801 requests, FULL CHAIN) and the canonical report equality (now including `ips`) with the regenerated `report_spl_py.json` and the targeted report |
| `splunk/ui/test/browser/ui_audit.cjs` | UI | capture `14-threat-ips.png` (light and dark) and the Metrics card; README table row |
| `tests/test_ip_timeline.py` | PY | The time lapse (23.14): the `timeline_step` table and its power-of-two folds; exact sparse rows of a hand-built address; the column sums equal `row.status`, `row.waf` and the non-thin requests; the points cap in build order; targeted and no-baseline runs; `IpAcc.add` totals unchanged; order-freedom under permuted partitions and merges, the spill round trip and older spills; `tally_missing == 0` on every fixture |
| `tests/test_js_parity.py`, `splunk/ui/test/ipstats.test.mjs` | JS | `report.ips` canonical-identical with the timeline on the full, targeted and cold fixtures; the `ipstats_timeline` vectors; the growable buffers (insert, bump, re-key) |
| `splunk/ui/test/timeline.test.mjs`, `ui.test.mjs` | UI | `ipTimeline`: engine source, the lower-bound fallback for older reports, `rebin`, `allowedSteps`, `invalid_ip`, `net:` excluded, `ip|ua` grouped, markers sorted and capped, no "succeeded" string, CSV formula cells quoted |
| `splunk/ui/test/browser/timelapse.spec.cjs` | UI | The drawer from Threat IPs, Investigate (one address, a range with "n of N") and the Graph selection panel (by pointer and through the Table view by keyboard); focus trap, Esc and focus return; the `tl` hash and a forged one dropped; Chart / Table; keyboard playback and the scrubber's value text; the CSV name and cells; reduced motion, forced colours, the 819 px sheet; a targeted run without a baseline ("not compared"); screenshots at 1 024 x 640 and 1 440 x 900, light and dark |

### 23.12 File ownership

| Builder | Files |
|---|---|
| **PY** | `webprint/ipstats.py` (new: `IpAcc`, `IpPart`, `build`, `finish`, constants); `webprint/aggregate.py` (3 fields, acc slots); `webprint/sessionize.py` (`on_drop`); `webprint/parallel.py` (thin side output, sign-in tally merge, `ReduceOut`/`PlanResult` fields); `webprint/extras.py` (`reduce_events(signins=)`); `webprint/campaigns.py` (`device` in joined events); `webprint/patternrun.py` (`devices_of`); `webprint/engine.py` (`AggRun.thin`/`signins`, `_detect_part` fold, `report["ips"]`); `webprint/analyst.py` (`finish` at the end of `analyse_all`); `webprint/target.py` (`PARTIAL`); `webprint/ir.py` (`vectors()["ipstats"]`); `tests/**` except the JS parity additions; `tests/fixtures/ir/vectors.json`; `docs/demo/data/*` (regenerated); `DESIGN.md` section 25; `README.md` (report fields); the regenerated Python e2e reports (`report_spl_py.json`, `report_target_py.json`) |
| **JS** | `splunk/ui/src/engine/ipstats.js` (new); `engine/aggregate.js`, `sessionize.js`, `plan.js`, `extras.js`, `campaigns.js`, `patternrun.js`, `pipeline.js`, `analyst.js`, `target.js`, `index.js` (exports); `splunk/ui/tools/parity_dump.mjs`; `splunk/ui/test/ipstats.test.mjs` (new), `engine.test.mjs`; the parity additions in `tests/test_js_parity.py`; `splunk/PARITY.md` |
| **UI** (after JS) | `splunk/ui/src/ui/**` (`app.jsx`, `views/ips.jsx` new, `views/investigate.jsx`, `components/IpMetrics.jsx` new, `charts.jsx` (`ipSeriesOption`, `stackedBarsOption`, `outcomeBarsOption`, `categoryBarsOption`), `model/report.js`, `model/api.js`, `labels.js` (`BASELINE_LABEL`, `AGGR_LABEL`, `WAF_LABEL`, `TARGET_LABELS.partial.ips_population`), `format.js` (`fmtDelta`), `style.css` (`.wp-delta`, the 100% bars)); the one line in `engine/index.js` `VIEW_METHODS`; `splunk/ui/test/ui.test.mjs`; `splunk/ui/test/browser/ips.spec.cjs`, `ui_audit.cjs`; `splunk/docker/page_e2e.cjs`; `docs/demo` (rebuilt with `node build.mjs --demo`); `screenshots/14-threat-ips.png` and the README table; `splunk/README.md`; `splunk/DESIGN.md` as-built notes |

The time lapse (23.14) follows the same split: PY `webprint/ipstats.py` and
`tests/test_ip_timeline.py`; JS `engine/ipstats.js`, `engine/memmodel.js` (`MEM.ipTlKey`) and
the vectors; UI `ui/model/timeline.js`, `ui/model/ips.js` (`ipTimeline`),
`ui/components/IpTimelapse.jsx`, `ui/charts.jsx` (`ipTimelapseOption`, `Chart.onReady`),
`ui/app.jsx` (`openIpDrawer`, the `tl` hash), `views/ips.jsx`, `views/investigate.jsx`,
`views/graph.jsx`, `labels.js`, `style.css` and `test/browser/timelapse.spec.cjs`.

PY and JS start together from 23.2 to 23.6 and the `vectors.json` `ipstats` format:
`[[input, expected], ...]`, where `input` is `{aggs: [SessionAgg.to_dict()], pats: [att id |
null], known: [bool], thin: {...}, signins: {...}, window: [a, b], flagged: [...]}` and
`expected` is the partial and the built `ips` block. The UI builder can start on the demo
report once PY regenerates it, and on a hand-written `ips` block before that.

### 23.13 As built: the tab and the Metrics card (UI)

* **Files.** `ui/views/ips.jsx` (the tab), `ui/components/IpMetrics.jsx` (Investigate's Metrics
  card, shown above Sessions for an `ip` or `cidr` query), `ui/model/ips.js` (the pure view model:
  `ipsPage`, `ipsSummary`, `ipRow`, `ipRows`), the four `ReportModel` methods `ips`, `ipsSummary`,
  `ipRow`, `ipRows` (also in `VIEW_QUERIES` and `VIEW_METHODS`, so engine runs answer them in the
  worker), chart builders `ipSeriesOption`, `stackedBarsOption`, `outcomeBarsOption`,
  `categoryBarsOption` and `bucketLabel` in `charts.jsx`, `MixBar` and `Delta` in
  `components/basic.jsx`, `fmtDelta` in `format.js`, and the labels in `labels.js`.
* **Deviations from 23.10.**
  * `ipRows({ips})` was added for the cidr form of the Metrics card (the addresses come from the
    lookup's `ip:` entities in the range); `ipRow` also returns `data` (the WAF, sign-in and
    Defender flags), so the card can say "no WAF logs" instead of 0.
  * `ips()` also takes `attack` (a bar of the attack-types or outcome chart), `subscription` and
    `resource_group` (the Azure resources filter). Sort keys: `risk`, `ip`, `verdict`,
    `requests`, `days`, `baseline`, `assets`, `types`, `ttb` (never blocked after any time, no
    anomaly last), `bytes` (out), `first_seen`; ties are more requests first, then the address.
  * `ipsSummary()` adds `malicious` (the likely-malicious rows split by duration bucket,
    aggressiveness and baseline, for the overlays), `resources` (`totals.resources`),
    `subscriptions` and `resourceGroups` (the filter menus), and `available: false` for a report
    without `ips` (the tab then says "This report predates Threat IPs").
  * Tiles: nine, `minmax(124px, 1fr)` so they sit in one row from about 1 280 px. A delta reads
    "▲ +183 (+39%) vs first half" (or "vs day 1", "vs previous day"); the arrow and the sign carry
    the direction.
  * The Azure resources card sits beside Targeted assets; its subscription and resource-group
    selects narrow its chart and table and the top-IP table (a chip above the table says so and
    clears it). Resource names and ids are untrusted text: shown capped (80 characters, the full
    id up to the engine's 512 in a title), escaped by Preact and in tooltips by `esc`; the portal
    link comes only from `azres.portalUrl` (strict pattern, encoded segments), opens in a new tab
    with `rel="noopener noreferrer"`. `portal.azure.com` is in `tools/rules.mjs` `HARMLESS_HOSTS`
    (an anchor, never fetched).
  * The Metrics card's answer is keyed by its query, so a new search never renders the last
    query's row.
* **Checks.** `test/ui.test.mjs` (model filters, sorts, paging, reasons, an older report, the
  targeted report, notes, cells, chart options), `test/browser/ips.spec.cjs` (keyboard, tiles,
  sorts, filters, resources and portal links, Enter on a row opens Investigate with FULL CHAIN,
  the cidr form, layout at 1 280 / 1 920 / 1 280 at 125% in light and dark, the targeted demo run),
  `ui_audit.cjs` (views `ips` default, malicious, resources; `investigate` metrics) and
  `splunk/docker/page_e2e.cjs` (203.0.113.150 with 801 requests, the estate's resource ids, the
  Metrics card with FULL CHAIN and portal links).

### 23.14 Per-IP time lapse (version 4)

**What it answers.** "What did this address do, bucket by bucket": requests by status and WAF
action, sessions started and active, the attack tier and execution of its sessions, the outcome,
and the events of its row (first malicious request, detection, first WAF block, CISA, kill chain,
ES notables) on one time axis, with a table equivalent. It is drawn from the engine's own fold,
not from the sessions the page happens to hold, so it is exact for every session of the address,
flagged or not.

**Basis.** A session counts in the bucket it **started** in, the same basis as
`ips.series.requests` and `IpAcc.breq`; a session can run up to 4 hours, so a long session's
requests sit in its first bucket. `active` is the number of sessions running in a bucket (start
to end).

**Step.** `timeline_step(first, last)` (JS `timelineStep`) from the address's own span of regular
sessions: 1 minute up to 2 h, 5 minutes up to 8 h, 15 minutes up to 48 h, 1 hour up to 14 days,
1 day above, then 1 day x 2^k so that there are at most `TL_BUCKETS_MAX = 400` buckets. Every step
divides every larger one, so `floor(floor(t/g)*g/G) == floor(t/G)`: re-keying is exact.

**The fold (`IpAcc`, FPRINT).** Two new slots, `tlg` (the current step) and `tl` (sorted parallel
int arrays of keys and 10 values each: 2xx, 3xx, 4xx, 5xx, no status, blocked, WAF detect,
challenge, log, allow). `session_tally` computes the 10 values once per session and adds them to
both the totals (`st`, `waf`) and the timeline, so the two cannot drift apart. A single-bucket
address stores nothing (its one key's tally is `st` + `waf`). `add` re-keys to a coarser step when
the span grows; `merge` re-keys both sides to the union span's step and merges the sorted runs.
Integer sums commute and the final step depends only on the union span, so any order of `add` and
`merge` gives the same keys and values (order-freedom, tested by permuting partitions). The spill
tuple appends `(tlg, k1, keys, vals)` and is read by length, so older spills load (no timeline).
`IpAcc.to_json`, the `ipstats` partial vectors, is unchanged. JS keeps the keys and values in
growable `Int32Array` buffers that start from one shared empty buffer.

**No new live column.** Lives are kept for every session for the whole detect; a per-session
timeline column would cost every session about 70-150 B. Instead, everything else per bucket
(started, active, anomalous, requests, max severity, attack tier, execution) comes from the live
columns that already exist (`start`, `end`, `requests`, `maxsev`, `cls`, `types`), and only for
kept addresses, in `ipstats.build`'s `ses_of` loop (JS: the `L` map).

**The row (`ipstats.build`).** For each kept address: dense arrays of `nb <= 400` buckets (freed
after the row); each `ip:` live (never a `net:` copy) adds to the bucket of its start, and `active`
is a prefix sum of start/end differences; `cls` gives `tier_max` (none/low/medium/high, attack tier
on the **signals** basis) and `exec_mask` (bits in `MATRIX_COLS` order: adaptive, scripted,
interactive, mixed, unknown, ai_suspected, ai_confirmed). The status and WAF columns come from the
fold. Sparse rows are emitted where something started, ran or was requested. Thin sessions (under
3 requests) stay in `thin` triples `[start, unit, requests]` by hour or day (the existing thin
keys and caps), never split by status. `tally_missing` is a consistency flag (expected 0).

**Shape.** `report.ips.timeline` = `{version: 1, basis: "session_start", steps, cols, exec_bits,
tiers, tier_basis: "signals", buckets_max: 400, points_max: 40000, rows_with, rows_total, points,
omitted_rows}`; `caps.timeline` = `{buckets_per_row: 400, points: 40000}`; each row gains
`timeline` = `{step, t0, nb, rows: [[i, started, active, anomalous, requests, blocked, s2xx, s3xx,
s4xx, s5xx, s_none, waf_detect, waf_challenge, waf_log, waf_allow, max_sev, tier_max, exec_mask],
...], thin: [[start, unit, requests], ...], tally_missing}`. Keys are in this order in both engines.

**Caps.** At most 400 buckets a row and 40 000 stored points (sparse rows plus thin triples) over
the report, about 2.4 MB of JSON at worst. The points cap runs in **build order** (rows sorted by
anomalies, requests, address at the end of `build`): a row that would pass it gets `timeline:
null, timeline_omitted: true`, and a later, smaller row can still fit. That order is
deterministic; `finish` (which re-sorts by risk) never touches a timeline. The counts are in
`ips.timeline` (`rows_with` of `rows_total`, `omitted_rows`) and the page says "n of N".

**Run types.** Full and targeted runs (each address of a range target has its own timeline); no
baseline (the timeline does not depend on it; the page says "Seen before: not compared (run
without a baseline)"); detail off (unaffected: the fold and the lives, not the results; only the
page's sessions lane falls back to flagged sessions, and says so). No window: no timelines
(`rows_with` 0).

**Page model.** `ui/model/timeline.js` (pure: `stepLabel`, `allowedSteps`, `rebin` (sums; max for
severity and tier; OR for execution; `active` becomes the peak), `fromEngine`, the lower-bound
`fromSessions` fallback for older reports, `outcomeByBucket` (attempted < indicated < confirmed;
never "succeeded"), `tableRows`, `toCsv` through `csvCell`) and `ReportModel.ipTimeline({ip,
step})` (`ui/model/ips.js`, a view query): the address is validated as one exact IP at full prefix
length (`invalid_ip` otherwise); the sessions lane (`ip:` rows of the address and its `ip|ua`
entities, at most 2 000, "n of N"), markers (at most 200: first malicious, detected = first seen +
time to detect, first block = first malicious + time to block, CISA first/last, kill-chain events
labelled campaign-level, ES notable times, 26.2) and resource lanes (25.2). The result stays under
about 200 KB.

**UI.** One `IpTimelapse` component in three places: the Investigate card (after the Metrics
card; a range offers a `<select>` over its listed addresses, at most 50, "n of N"), the
`IpDrawer` opened from a Threat IPs row's "Time lapse" button, and the Graph selection panel's
"Time lapse" button (a client `ip:` node or a session of one). The drawer is a modal dialog with
its own focus trap; Esc closes it and focus returns to the opener; below 900 CSS px it is a
full-width sheet, above a 720 px right drawer. `#ips?tl=<ip>` and `#graph?...&tl=<ip>` reopen it;
only a strict single address is accepted, anything else is dropped with a notice. The chart (one
ECharts instance, `role="img"`, a summary label) has requests by status with a dashed Blocked
line, WAF actions, session bars in lanes High / Medium / Low / None of attack tier (signals) with
an outcome glyph, events and resource lanes. Playback (step back, play/pause, step forward, a
scrubber with UTC value text, speed, highlight or build up) moves only a cursor series; it never
autoplays, stops when hidden or closed, and with reduced motion runs without animation at ticks
of at least 1.5 s. The Table (the default under forced colours) lists every bucket, the cursor row
`aria-current`, with Download CSV (`<runId>.<ip, ":" as "_">.timelapse.csv`, every column, formula
cells quoted). The tier and execution come from the engine's classification, whose rules are unchanged
(interactive and AI-suspected sessions are capped at medium); the text always lists Unknown when
its bit is set, and AI reads "AI tooling: suspected (not attribution)" or "confirmed (host
telemetry)" (a user-agent claim is never attribution). All log-derived text is rendered as text nodes; no address is written
to storage or to a progress event.

## 24. CISA rule indicators: IR slot, SPL and parity

webprint matches the vendored CISA Sigma rule 261455 (ARTEX, TLP:CLEAR) against the raw
records in all three engines (Python `webprint/cisa.py`, JS `engine/cisa.js`, the generated
SPL). Only indicator ids travel; values stay in the compiled table and appear in
`report.cisa.indicators` for hit ids only. `DESIGN.md` section 26 is the Python half (compiler,
matching rules, engine effects); this section is the shared contract.

### 24.1 Interfaces (frozen)

1. Compiled table, format 1: `webprint/rules/compiled/c261455.py` and its browser copy
   `src/engine/generated/cisa_c261455.json` (both from `webprint rules compile`); tag
   `c261455@<digest12>`. The browser copy is the wp-r18-v1 wrapper `{encoding: "wp-r18-v1",
   prefix, digest, table}`: every string value of `table` ROT13 on letters, ROT5 on digits,
   `.` and `~` swapped, then reversed by code point (self-inverse; keys unchanged).
   `engine/cisa.js` `TABLES.<prefix>` decodes it lazily, once per realm, into the plaintext
   table; `digest` is the sha256 of the plaintext canonical table, as in Python.
2. IR v3: `NSLOTS = 30`, `IOC_SLOT = 29` (`ir_schema.json` `ioc_slot`, `ioc_key`,
   `slice_category`, type `ioc`). f29 = `""` or `c261455@<digest12>|<id>[@a](;<id>[@a])*`,
   <= 64 ids by priority tier then id number, emitted in id-number order. `~drop` rows: f29
   empty (a row with a hit or a listed IP-set address is never dropped). `~end` rows: f29 =
   the tag, or `off` from the `_nocisa` macros; absent in IR v1/v2.
3. Record key `webprintCisa` = the cell text; presence means "evaluated": never re-matched,
   only validated (unknown ids dropped, another digest ignored and counted `cisa_stale_key`,
   malformed `cisa_bad_key`). `row_to_record` / `records.js` write it on every row.
4. Item field `ioc` (last field of `WebRequest`, `WafHit`, `ExtraEvent`): slot ids merged with
   engine roles (`@a` > `@c` > mention), id-number order.
5. Slice records `{"category": "webprint:slice", "webprintCisa": <~end f29>}` after each
   complete IR file: counters `cisa_slices_on|off|stale|untagged`, from which
   `report.cisa.status` is derived (`on`; `off` when every slice is off; otherwise
   `partial: <reasons>` in the fixed order: some slices off, IR v1/v2 untagged, another table
   revision, malformed keys). `report_base` derives the status first, then deletes
   `cisa_slices_on` from `parse_stats` (raw and IR runs keep identical reports); `ipstats`
   takes the status from `report.cisa.status`.
6. Parse counters: `cisa_records`, `cisa_records_<src>`, `cisa_hit:<id>|<src>` (moved out of
   `parse_stats` into `report.cisa`), `cisa_suppressed`, `cisa_bad_key`, `cisa_stale_key`,
   `cisa_extras_events`, `extras_kept_ioc`, `cisa_excluded`.
7. Report: `anomaly.cisa`, `episode.cisa` (only when present), `campaign.cisa`,
   `report.cisa`, `report.ips` v2 CISA fields (`DESIGN.md` 26.5-26.6).

### 24.2 Generated SPL (`ir.spl()`, `macros.conf`)

| macro | definition |
|---|---|
| `webprint_ir_web_pre` | `` `webprint_records` | <pre> | <typed> `` |
| `webprint_cisa_core` | the shared matcher: per-field gate (trie regex chunks <= 8 000 characters), buckets of 32 ids, per-id `match()` with the mode's boundaries, the `session` anchor, clause flags and filter (`mvmap`), `wp_cs` |
| `webprint_cisa_web` | the web event (`wp_t1` raw `details` / `requestHeaders`, header names `wp_hk`/`wp_hl`), `webprint_cisa_core`, the tier sort (`printf("%05d", tier*10000+n)`, `mvsort`, `mvindex 0..63`, re-sort by number) -> `wp_ioc` |
| `webprint_ir_web_project` | `eval f00=..., f28=..., f29=wp_ioc` |
| `webprint_ir_web_body` / `_nocisa` | pre, [cisa], project |
| `webprint_ir_tail` / `_nocisa` | today's tail with `f29="<tag>"` / `f29="off"` on the `~end` row |
| `webprint_ir_web` / `_nocisa` | base, terms, body, tail of the same variant |
| `webprint_ir_extras_pre` | base, extra terms, records, xpre |
| `webprint_cisa_extras` | the extra-source event, `webprint_cisa_core`, the S-field IP set -> `wp_ioc`, `wp_xipset` |
| `webprint_ir_extras_project` | the drop guard `isnull(wp_ioc) AND isnull(wp_xipset)`, xtr, `f29=wp_ioc` |
| `webprint_ir_extras` / `_nocisa` | pre, [cisa], project, tail |

Non-ASCII needles are written as `urldecode("%XX...")` pieces so `macros.conf` stays ASCII.
`macros.conf` is about 216 KB (`webprint_cisa_core` about 137 KB, shared by web and extras).
`ingest/spl.js` picks the `_nocisa` names when the app setting `cisa` is off. The 460b53c test
"the split expansion equals the unsplit text" holds for the `_nocisa` expansion apart from
`f29`.

Splunk eval typing, pinned by the docker e2e (Splunk 10.6, `splunk/docker/RESULTS.md` step 4c):
`json_extract` returns a JSON-typed value that `mvmap` refuses ("The arguments to the 'mvmap'
function are invalid") and `mvappend` refuses or silently drops; `mvappend` needs at least two
arguments. `cisa_spl.sval` therefore writes every value as `"" . <expr>` (a string, and a null
stays null; `tostring(null())` would be the text `Null`), and `cisa_spl._mv` leaves a single
value outside `mvappend`. Splunk's `(?i)` folds U+212A to `k` and U+017F to `s` (also other
Unicode case pairs, which cannot meet an ASCII needle), so the table carries
`fold_extra = {"\u212a": "k", "\u017f": "s"}` and the Python and JS matchers fold them too
(`DESIGN.md` 26.2); with that, the 59 frozen vectors through the SPL projection equal
`ir.project_record` row for row.

Search time (docker e2e, three alternating runs; see `splunk/PERFORMANCE.md`): the CISA macros
add about a third to `webprint_ir_web` on the live day (54 453 web rows: 14.7-15.0 s against
10.7-11.3 s for `_nocisa`), 46 % on the ten-day baseline window (31.3 s against 21.4 s, one run),
and about 0.2 s to `webprint_ir_extras` (1 461 rows). The design's estimate was +15-25 %.

### 24.3 What JS must match

* `engine/cisa.js`: `slot`, roles, `merge`, `evaluate` (strength, clause, attributed / shared /
  claimed, qualifies), `cell`, `ipset_hit`, `validate`, `info` (cats, ids in priority order,
  strength, clause) on `splunk/ui/test/fixtures/cisa_vectors.json` and 4 000 random records
  (`tests/test_js_parity.py::test_cisa_matcher_identical`).
* `SummaryAcc` (session ids <= 32, episode ids <= 16): `ids_add` keeps the smallest priority key
  `(tier, id number)` and the best role per id; `emit_ids` takes the cap best by key and emits
  in id-number order; `merge_summary` re-keys ids with `_prio(id, "afd", clause)`; counters
  add, except in `union_cisa` (campaigns), where `cats`, `roles` and `req` take the element-wise
  maximum so that re-absorbing a member on a later detect changes nothing.
* Correlate: `_ioc_roles` in premark (best address `@a`, other listed IP fields incl. every raw
  XFF hop `@c`, suppression), WAF near-hit ids into the access row, WAF-only union, APIM exact
  join `fid@a` and the APIM ids into the access row; `SessionAcc` skips exact APIM rows in `ip:`
  views.
* Sessionize `cisa_keep`, fingerprint `cisa_ioc` (text, tags, refs), pattern
  `cisa_artex_ioc`, the PATTERN flag fallback (`pat[6]` = the score of a matched
  `cisa_artex_ioc` or null; `flag_patterns` adds PATTERN when it is >= `pattern_flag_score`,
  after the high-confidence top-attack rule), the match order (`patterns.Matcher.match`: with
  `beh` = the best score of another attack/abuse-family match, `cisa_artex_ioc` sorts with key
  `(-min(score, beh), 1, family order, id)` and every other match with `(-score, 0, family
  order, id)`; without `beh` it sorts normally; the score itself is not changed), `analyst` factors / cap / actions /
  `cisa_corroborated`, prompt `cisa` evidence and `CISA_CONTEXT` (`generated/prompt.json`
  `cisa_context`), ipstats v2 (`IpAcc.cisa`, `T_CISA` = 11 with 11-element thin records still
  accepted, keep set, `_CisaTotals`), `report.cisa` (`report_base`, `fill_indicators`).
* Vectors: `tests/fixtures/ir/vectors.json` `cisa` (cells, drops, validation, slices) and the
  `ipstats` case `cisa` (caps `[anomalous, top, cisa]`).

## 25. Asset engagement: `report.assets`, the Assets tab

The browser engine builds `report.assets` (version 1) byte for byte like Python. `DESIGN.md`
section 27 is the contract (JOIN `origin_rid2`, the 17-slot rid vector, `edge_rm`, `rid_rules`,
FPRINT cells, the thin `T_RID`, rows, columns, cells, caps, targeted mode). This section covers
the port, the tab, the tests and who owns which file.

### 25.1 Port (`splunk/ui/src/engine/`)

| File | Change |
|---|---|
| `assets.js` (new) | the port of `webprint/assets.py`: constants (`caps`), KMV, outcome tiers and flags, risk, campaign collapse, `AssetPop`, `build`, the thin-tally helpers (`thinRidAdd`, `thinRidPut`, `thinRidPairs`) |
| `parser.js` | `origin_rid2` is the last field of the request row (index 53) |
| `correlate.js` | the reference post-pass, the streaming correlator's `fdref` / `_rid2` and `assets_rid2_missed`, `BFact.front` = `[group, entity, ts, id]`, `Patch.rid2_only` |
| `plan.js`, `pipeline.js` | the rid2 patch is routed to the Front Door row's partition at rank 0, after that row's own patch; REDUCE keeps a list of patches per request |
| `aggregate.js` | the rid vector, `EdgeAcc.rks`, per-rid WAF rule labels, `edge_rm`, `rid_rules`; the exactly joined APIM row is not credited |
| `ipstats.js` | `IpAcc.cells`, `T_RID = 12`, `AssetPop` in the parent stream, `report.assets = assets.build(...)` (null with `assets_enabled = false`) |
| `hash.js` | a non-caching `pathHash` for the KMV |
| `index.js` | exports; `assets` in the view-query list |

The JS fold has no merge between workers (the worker pool only scores), so the determinism
check is partitions and join shards 1, 3 and 8 against Python's workers 1 and 3. The memory gate
(300 B per cell) is missed: 567 B per cell measured (`bench/assets_memory.mjs`), so the
high-cardinality limit drops to about 1 million addresses per 4 GB worker, or 1.5 million with
`assets_enabled = false` (`splunk/PERFORMANCE.md`).

### 25.2 The tab (`splunk/ui/src/ui/`)

**Assets** sits between Threat IPs and Graph. The files:

* `model/assets.js`: pure decode of `report.assets`; columns in UI order (`max_risk` from the
  Threat IPs row or the campaign, highest first, null last, then build order); the "Anomalous
  or CISA" filter; the exact "other" (each row's sums less every column that passes the filter,
  whatever the scroll); find; cell texts and reasons; click-target validation (an IP literal
  or `^K\d+$`). `ReportModel.assets()` serves it as the `assets` view query.
* `charts.jsx`: `assetEngagementOption` (an ECharts custom series).
* `components/AssetStrip.jsx`, `AssetTable.jsx` (`role="grid"`, roving tabindex) and
  `AssetDetail.jsx` (the pinned detail, built from text nodes).
* `views/assets.jsx`: controls, legend, caption, canvas keyboard with a polite live region,
  notes, reason and re-run states. The "Anomalous IPs only" / "Anomalous or CISA IPs only"
  toggle starts unchecked for every run (all columns, anomalous or not, are shown; the
  caption, the "other" note and the counts follow the toggle). The engine still writes
  `report.assets.defaults.anomalous_only` (report bytes and parity unchanged), but the UI no
  longer uses it as the initial state.
* `app.jsx`: the tab; `investigate(q, {hosts, resource, resourceName})`, with the filter kept in
  `#investigate?hosts=...`.
* `engine/lookup.js`: an optional `hosts` filter.
* `views/ips.jsx` and `model/ips.js`: `resource`, `resource_blocked` and `resource_row` (the
  addresses whose resource list was cut at 16, through `report.assets.ip_rows`) filters, and
  an exact `ip` filter for the Assets view's "Threat IPs row".
* `style.css`: the `--cell-*` tokens for both themes.
* **Time lapse resource lanes (23.14).** When the address is an Assets column, its lanes come
  from its Assets cells (one lane per resource, with the cell's first and last times, requests,
  blocked and outcome), ordered by first time then name, at most 64 ("n of N"; 4 drawn at
  1 024 px, 8 from 1 200 px). Otherwise (the column cap left it out, or the report predates
  `report.assets`) they fall back to the row's `resources` list, which has no times: the names are
  listed in the notes only, and the page says so. "New resources" per bucket counts lanes whose
  first time falls in it.

All log-derived text (resource names, rule labels, hosts, campaign samples) is rendered as text
nodes or escaped tooltip HTML. Portal links are built only from strict resource ids
(`https://portal.azure.com/#resource/subscriptions/...`, `rel="noopener noreferrer"`). No new
host, dependency or permission is added, so `APPINSPECT.md` is unchanged.

### 25.3 Tests

* `splunk/ui/test/assets.test.mjs`:
  * the 22 build vectors (15 frozen design cases and 7 review regressions), byte-equal to
    Python;
  * the `vectors.json` "assets" join and aggregate cases, through the reference correlator and
    the plan at 1 and 4 partitions;
  * the demo block at partitions 1, 3 and 8;
  * "other" is never negative, and `assets_enabled` off gives null;
  * a targeted run equals `report.target.py.json.gz`.
* `test/ui.test.mjs`: the model, links and the chart option.
* `test/browser/assets.spec.cjs`:
  * light and dark at 1280-1920 px and at 125% zoom, with rows aligned and 3:1 cell contrast;
  * a one-line legend at 1440 px and its keyboard disclosure; the column window filling the
    width with no overlap of the other bar or sparklines, growing with the width and on a
    resize; the Table's sticky Asset column, reachable last column and no clipped cell text;
  * CVD screenshots and the keyboard;
  * the Table equals the chart;
  * Investigate and Threat IPs click-through;
  * an XSS fixture;
  * forced colours and a targeted run.
* `tests/test_js_parity.py`: the demo report (with `report.assets`), targeted runs and the
  estate3 variants are byte-identical.
* The docker e2e (`page_e2e.cjs`) opens **Assets** on the full run and on the targeted run. On
  both, the Table cells, the column order and the exact "other" must equal the run's own
  `report.assets` through `model/assets.js`, and so must the strip's per-resource numbers (IPs,
  anomalous IPs, blocked->2xx IPs, risk). On the full run it also checks the caption counts,
  one strip row per resource, a pinned cell's detail and its portal link; the classic view now
  boots with 10 tabs. It takes screenshots
  `screenshot-asset-engagement.png` (dark), `-light.png` and `screenshot-asset-detail.png`.
  The canonical reports, which carry `report.assets`, must still equal Python's.

### 25.4 Ownership

* Python: `webprint/assets.py` and the JOIN / REDUCE / FPRINT hooks (`DESIGN.md` 27.1).
* Engine port: `splunk/ui/src/engine/assets.js` and the hooks in 25.1.
* UI: the files in 25.2.
* Integration: `page_e2e.cjs`, the screenshots, `RESULTS.md`, `PARITY.md` and both
  PERFORMANCE files.

---

## 26. Splunk context: ES notables, `ip_intel` and the risk index (`ingest/context.js`, the UI)

`DESIGN.md` section 28 is the contract (decisions, pipeline, guard, SPL safety, `ctx_input` v1,
`report.context`, settings, the docker gates). This section covers the browser side.

### 26.1 Files

| File | What |
|---|---|
| `engine/context.js` | the port of `webprint/context.py` (settings, scope, `ti_parse`, guard, `threatList`, `build`/`attach`/`apply`, `validateInput`, cache key); byte-identical on the 15 frozen cases of `tests/fixtures/context/vectors.json` (sha256 `cf971f45…`) |
| `ingest/context_spl.js` | the port of `webprint/context_spl.py`: every search text, the probes, the macro plan, job message classes, result rows → input rows; byte-equal on `ir.vectors()["context"]` |
| `ingest/context.js` | `ContextFetcher`: probes P1-P7, the macro chain (403 → POST `search/parser`), the TERM canary (24 h), the range pull and pre-pass, the chunked post-pass with one split-retry (addresses still cut go to `failed_ips`), job results read in pages of 50,000 up to `resultCount` (the results endpoint stops at `maxresultrows` whatever `count` asks), the job lifecycle (`auto_cancel=300`, job-not-found retry once → `interrupted`), 401/403/404 mapping, owner classes; `Semaphore(2)` shared with the IR slices |
| `engine/index.js`, `worker/host.js` | seven RPCs (`ctxStatus`, `ctxProbe`, `ctxSettings`, `ctxSetSettings`, `ctxFetch`, `ctxApply`, `ctxExportInput`) and three view queries (`ctxSummary`, `ctxLists`, `ctxPanel`); the live TI before ingest inside `detect`; the post-pass after it with a per-run generation counter (a settings change makes a running post-pass stale; it still clears `pending` when it ends, unless a newer fetch is running); `ctxChanged` events; a live input goes through `validateInput` like a loaded file, so `cr.input` and "Download context input" hold the keys of design ctx 6.6 only |
| `engine/run.js`, `tools/parity_dump.mjs` | `runIr({contextInput})` and `--context-input`, as `ir.run(context_input=...)` |
| `ui/model/context.js`, `ui/views/ips.jsx`, `ui/components/ContextPanel.jsx`, `ContextSettings.jsx`, `SessionPanel.jsx`, `views/settings.jsx`, `views/data.jsx`, `views/anomalies.jsx`, `labels.js`, `style.css` | the UI below |

### 26.2 UI

* **Threat IPs.** One 96 px column "ES context (not scored)": `5 · 2 open`, `5 · ?` (status
  unknown), `0`, or `–` with the reason in the title; then `ES risk 140`, `ES threat match`, and
  in display mode `TI (not scored) 80`. Missing, failed or cut data is a dash or "lookup failed",
  never 0. Outside Splunk Web (the demo) the column is still there, every cell a dash whose title
  says Splunk context needs the app inside Splunk Web. In feed mode the Verdict cell carries a
  `TI` tag ("fed WEB-031 (scored)"). The ES filter (any, in notables, open, before window, gap,
  closed-but-malicious, TI, risk > 0, near activity) combines with the Show filter and has a
  "source side only" toggle; both are disabled while the post-pass runs. A "Splunk context" tile
  (three lines, each opening its filter), a status chip ("as of", Refresh, Download / Copy the
  context input), the notes, the gap list (TI-only rows hidden by default) and the "ES closed,
  webprint disagrees" list. "Bytes out" is dropped while context is shown (no column chooser).
* **Late arrival.** The post-pass result fills the rows already shown (`ctxChanged`); the table
  re-sorts only when the ES column is the sort key; selection and scroll are kept.
* **Investigate.** `ContextPanel`: "Used in scoring" (TI entries, seen in client / socket / XFF,
  attribution) apart from "Context only" (notables table with sides, counts before/during/after,
  open, ES urgency or severity, status, owner class, last time, the Incident Review link and
  "Copy id"; ES threat match; risk — "lookup failed … not 0" when the address's risk chunk
  failed, never "ES risk score 0"). Status, owner and open are greyed after 24 h. The
  Incident Review link is built in code: a validated event id, the locale from a fixed regex, a
  same-origin assert, `rel="noopener noreferrer"`; "Show in Search" takes only a validated
  address and validated field names. Imported reports never link.
* **Session panel.** A compact "ES context: 5 notables (2 open) · ES risk 140 · TI 80 (scored)".
* **Time lapse markers (23.14).** With `report.context`, each notable rule of the address adds
  `es_first` and `es_last` markers (and `es_event` when its event time differs from both), shown
  as squares in the Events lane and as notes of their bucket, labelled "ES notable first: <rule
  title>" as text. They are display only and never scored. Without context there are none.
* **Settings.** The card of 13.7.
* **Data.** A `ctx_input*.json` file is applied to the open engine run (refused when its feed hash
  differs from the run's: load it before Analyse, or refresh); "Skip Splunk TI for this run".
* **Anomalies.** JSON export drops the context unless "Include ES context" is ticked.
* **Forced colours.** The `TI` tag and the glyphs keep a `CanvasText` border; glyphs always come
  with words.
* **Assets marks (design 11.6).** A separate view query, `ctxAssetMarks` (`assetMarksOf` in
  `model/context.js`, refetched on `ctxGen`, so a late arrival fills the marks in place), gives
  the marked address columns (`assetMark`: ● open notable, ○ notables none open or open status
  unknown (`openUnknown`, raw mode or status not known: the words say "open status unknown",
  never "none open"), the `TI` flag
  with "scored" only when the entry fed WEB-031, and the ES risk score when it is above 0), the
  session panel's compact line of every address column in the scope, and per campaign column
  the members (`report.campaigns[].ips`) with an open notable, notables (none open), notables
  of unknown open status or TI. The view shows
  an "ES context marks" toggle only when the report carries `report.context`; it defaults on
  when at most 30 % of the visible address columns would be marked (`marksDefault`, with the
  note otherwise) and the choice is kept in `#assets?es=1|0` (`esMarksPref` in `app.jsx`, so
  `hashOf` writes it back on every tab switch to Assets). With the marks on: the chart's
  rotated labels end in fixed glyphs in the `--accent` token (`203.0.113.150 ●TI`,
  `K0015 ×40 · 3●`; never a Splunk string), a cell from 22 px wide draws the ES glyph in the
  third slot (bottom left; CISA > SAB > ES, narrower cells drop it), the tooltip ("ES context (display only): open ES notable, …") and the
  live region add the mark text, and the legend gains "ES ● open notable · ○ notable(s) · TI threat
  intel" with a disclosure entry. The Table view's header carries the mark (`aria-hidden`) and
  its words in a visually hidden span and the title, and each cell's accessible name and title
  end in ", open ES notable, ES risk 140, threat intel 80 (scored)". Since the Table's columns
  are the addresses, the marks sit in the address headers and cell text rather than in a
  separate "ES context" column. The pinned detail adds "Splunk context: 5 notables (2 open) ·
  ES risk 140 · TI 80 (scored) (display only …)". No context, an address out of the
  scope, a failed lookup, no access or a risk of 0 give no mark and no text, never 0 (a risk
  under 0.5 reads "<1" in the marks and the compact line alike: `riskText`). Forced colours draw the marks in `CanvasText` (`forced-color-adjust:
  none`). Cell outcome colours never change.
* **Notables table fit.** The panel's notables table wraps its headers, wraps "Last" between
  the date and the time, keeps "Before / in / after" on one line (its full name in the header's
  `aria-label`), caps the rule column, and the links are compact: "Review" (accessible name
  "Open in Incident Review (a new tab)"; a disabled one carries "(Incident Review: unavailable …)"
  in visually hidden text, not only a title) and "Copy id" (accessible name "Copy id (the
  notable's event id)", so the visible label is in the name, WCAG 2.5.3),
  wrapping onto two lines. No column is cut at the panel's edge from 1,100 px to 1,920 px
  (screenshot 24 used to end in "Inciden…").

### 26.3 Not built

* ES 8: the link uses the classic `incident_review` path plus "Copy event id"; `siteEs` is not
  probed, so imported reports never link.
* The live ES checks (design 14.4) were not run: no ES site.

### 26.4 Tests

`test/context.test.mjs`, `context_spl.test.mjs`, `context_fetch.test.mjs` (fake client:
macro depth, 403 → POST parser → single / raw, canary, split-retry and still-cut addresses in
`failed_ips`, results paged past `maxresultrows` with the pre-pass guard sentinel kept, warnings,
`earliestTime` clamp, generation, semaphore, owner classes), `context_ui.test.mjs` (also a risk
lookup failed for one address, the Assets "(not) scored" text, the Assets marks over the
report's columns with campaign counts and compact lines, marks that never read 0, the 30 % rule,
a settings change during a post-pass); `ui.test.mjs` (the chart labels' mark suffixes, the 22 px
glyph slot, the Table's column marks, `#assets?es=`, and the chart caption and the Table footer
counting the same shown columns); `context_spl.test.mjs` also checks `validateInput` on the Python-made hand-edited
inputs of `ir.vectors()["context"]["validate_input"]` and the pre-pass guard caps;
`test/browser/context.spec.cjs` (every status, the lists, the panel, the link, an XSS fixture,
stale cells, late arrival, forced colours, no off-origin request; the notables table with no
column cut or cell clipped at 1,100-1,920 px; the Assets marks: no toggle without context, the
30 % default, the legend and its disclosure, the Table header mark and accessible text, the cell
names, an unmarked column without ES words, the pinned compact line, dark and forced colours,
the toggle off and `#assets?es=0`); the docker steps 4e, 5c, 5d
and 6b (`splunk/docker/README.md`, `RESULTS.md`).

`context.build` on the e2e input (661 scope addresses, 14,165 guard rows, 2,788 ranges) took
1,082 ms because the guard parsed every window address once per range, three times per build.
`engine/context.js` now memoises the parsed addresses and finds an IPv4 range's matches by
binary search over the sorted guard rows: 193 ms (581 ms with 20,000 notable and 20,000 risk
rows); still above the design's 50 ms budget (PERFORMANCE.md, "Splunk context").

## 27. IP allow-list in the app (Settings, import/export, Threat IPs, Investigate)

`DESIGN.md` section 29 is the contract (formats, validation, `report.allowlist`, the marks,
suppression and conflicts, parity). `engine/allowlist.js` is the byte-identical port of
`webprint/allowlist.py`. This section covers the browser side.

### 27.1 Storage and RPCs

* The list lives in the engine's own storage, `settings/allowlist.json` under the user directory
  (OPFS when available, else memory for the tab, said so on the card), stored as the canonical
  JSON export. Never `localStorage` or `sessionStorage`. A damaged file reads as an empty list
  with a warning on the card.
* RPCs (`engine/index.js`, `worker/host.js`, none exclusive): `allowlistGet`,
  `allowlistPreview` (parse, validate and diff an import or a paste without saving; warns about
  entries expired at the open run's window end), `allowlistSet` (import with merge or replace,
  add or edit up to 100 entries, remove, clear), `allowlistExport` (csv, txt, json: the bytes of
  `webprint allowlist export`), `allowlistApply` (one run). Every mutation runs under a Web Lock
  on the file and carries the digest the page last read: a different digest (another tab saved
  first) saves nothing and returns `{conflict: true, digest}`; the page reloads the list and
  says so.
* Imported files are untrusted: at most `MAX_BYTES` are read (the page cuts the file before
  sending it), UTF-8 only, line and entry limits, JSON `__proto__`/`constructor`/`prototype`
  keys refused, CSV export cells formula-escaped by `csvCell`. Nothing is sent outside the
  browser; there is no new REST endpoint.
* A save re-applies the list to every engine run open in the tab (`AL.apply`, then the model
  re-indexes) and `detect` applies it to new runs; imported (read-only) reports keep the marks
  they were saved with (R19), and the Settings card says when the open run's list differs.
  `ctxApply` re-runs `AL.finalize`, so a threat-intel hit that arrives later turns a suppressed
  address into a conflict.
* The demo keeps its parity badge: `runDemo` / `runDemoTarget` detect with `allowlist: false`,
  check the canonical sha256, then call `allowlistApply`. With an empty list every report, view
  and export is byte-identical to a build without this feature (no `allowlist` key, column or
  facet).
* No allow-listed address goes into engine events (progress or otherwise), `localStorage` or
  `sessionStorage` by this feature; the confirmation toasts name it on screen only.

### 27.2 UI

| Where | What |
|---|---|
| Settings, IP allow-list card (`components/Allowlist.jsx`) | the table (address or range, reason, expiry with its status against the open run's window end, findings hidden in the open run), filter, 100-row pages; add form with validation and the hint for host bits; Edit, Remove (confirmed), Clear all (confirmed); Import... and Paste... open the preview; Export CSV / text / JSON and Copy; the open run's conflicts |
| Import preview (modal) | format (auto, csv, txt, json), Merge or Replace, counts (added, changed, removed, unchanged), errors and warnings per line in tables (Apply disabled while there is any error, said in an `aria-live` line, and while a new preview loads after a format or mode change), a /16-/23 or /48-/63 range needs an explicit confirmation (asked again after a format or mode change), "Applies to N open runs" |
| Data | a `.csv`, `.txt` or `.json` whose name matches `(allow|white)[-_. ]?list` opens the same preview (IR content and reports keep their own rules: a `.json` must hold `entries` and no `anomalies`); several dropped together: the first opens, the others are named in an error (one preview at a time) |
| Threat IPs | an Allow-list column with *Allow-list this IP* (or Remove) per row; the dialog offers the exact address or its /24 (/64), reason (required) and expiry (none, 30, 90 days, a date), previews the findings it would hide and says when it would be a conflict instead; the verdict cell carries an *Allow-listed* or *Allow-listed, conflict* badge (text, not colour only) |
| Investigate | a banner: the entry, its reason and expiry, what is hidden, the conflict, Remove; or *Allow-list this IP* |
| Threat IPs, Anomalies, Overview | suppressed findings are hidden by default and left out of the verdict tiles and the filter counts, with a note ("N allow-listed addresses not counted"); *Show allow-listed (N)* (`aria-pressed`, a check mark and bold when on, an outline in forced colours; kept for the tab, not stored) brings them back greyed and sorted last; a conflict banner lists the conflicting addresses with what each hits (the entry's reason is in Investigate and the Settings card) and opens Investigate |
| Graph | the anomalies and all scopes leave out suppressed anomalies (a client is flagged only through a shown anomaly), with a note and the same toggle; entity, campaign and cluster scopes draw everything; an allow-listed client's details carry the badge (the `allowlisted` and `al_conflict` client bits in `IPF`) |
| Campaigns | never hidden; an "N members" allow-listed badge (conflict variant) |

### 27.3 Tests

`test/allowlist_ui.test.mjs` (the view models on the demo report with
`tests/fixtures/allowlist/demo.csv`, the Data routing, the RPCs on memory storage: conflict
digests, export bytes, re-apply, clear restores the canonical report, untrusted JSON) and
`test/browser/allowlist.spec.cjs` (add from Threat IPs, hidden and the toggle, the ARTEX
conflict, the Investigate banner, remove restores the canonical sha256; import errors, Merge and
Replace, export bytes equal to the Python CLI's, a `whitelist.csv` drop, persistence across a
reload with no address in web storage or engine events); `test/browser/allowlist_ux.spec.cjs`
(the "What to allow-list" group ARIA, focus back to a usable control after Paste preview and
Clear all, a time-of-day expiry kept by Edit, a cleared date refused, two files dropped at once,
the Overview and Graph toggles).

---

## 28. AI fidelity and the High-fidelity preset in the app

The browser side of DESIGN.md section 30: the engine twins (`engine/react.js`, `aifid.js`,
`hifi.js`) produce the same bytes as Python (splunk/PARITY.md), and this section covers how the
app shows them. Nothing here changes a score, verdict, ranking or campaign, and nothing is
written to Splunk.

### 28.1 Model and RPC

* `ui/model/hifi.js`: `hifiOf` (the engine's `evaluate`, memoised per report, threat list,
  network lists and the report's allow-list and context blocks), `hifiSummary`, `hifiExport`
  (csv, txt and lookup with the engine's bytes; the run id appears in the file names only),
  `aiConfOf` and `ipAiFidelity` (the engine's `aifid.reasons` plus the address's families).
* `ui/model/report.js`: `ipsHifi`, `ipsHifiExport` and `ipAiFidelity`, served as worker view
  methods (section 12). There is no REST endpoint.
* `ui/model/ips.js`: the Show filter `hifi` (AND with the text, attack, resource and ES filters
  and the allow-list toggle; suppressed rows stay hidden as everywhere), rows that carry their
  families, reasons and block-list reason under the preset, and the sort keys `aifid` and
  `hifi`. The anomalies filter gains `react: "fired"`.
* Engine runs pass `trusted_proxies`, `allow_cidrs` and `afd_backend` to the block-list
  exclusions.

### 28.2 Views

| Where | What |
|---|---|
| Threat IPs | *High fidelity* in the Show control (a pressed-button group). Under it: the note "N of M listed addresses have at least two independent strong signal families (K have one)." followed, only when an allow-list is applied, by "Allow-listed addresses without a conflict are hidden." (or "N allow-listed addresses are hidden.") in the hide mode and "Allow-listed addresses are shown." with the toggle on; *Export* buttons CSV, IP list (.txt) and Splunk lookup (.csv), disabled with the title "no address qualifies" when none does; the disclosures *Why each address qualifies* (address, family chips, block-list status, reason lines, notes) and *How High fidelity is chosen* (the families and caveats). The **Why (High fidelity)** column shows family chips (word and border, never colour alone) with the reasons in the cell title. The **AI fidelity** column ("unconfirmed · 3/3 signals", "suspected · low", "suspected · low, behaviour only" (the reaction signals alone, no external corroborator; its title starts "AI assistance suspected (low, behaviour only)"), or a dash; never styled as AI tooling recorded) appears in every filter when the rows carry `classify.react`; a report from an older engine shows "Reaction evidence not in this report (older engine)". Toasts give a count only ("Exported 1 address") |
| Investigate | the **AI fidelity** card after the classification summary: the state and ceiling ("AI involvement unconfirmed · highest reachable from web logs: medium", or "AI assistance suspected (low, behaviour only) · highest reachable from web logs: medium" when the reaction signals alone gave the label), three lists *Fired*, *Not fired or contradicted* and *Missing data*, each item with a state mark (✓ fired, ? missing, ...) and the measured values, the corroborators (not claims) and the adaptive precondition, the next step, starting with a capital as in the CLI (for a behaviour-only low: "Next: Medium needs one external corroborator, one of: …", the four corroborator texts), "AI tooling recorded needs host telemetry (Defender) joined to the campaign." only when `no_host_telemetry` is missing ("Host process telemetry is joined for this campaign and recorded no AI tooling." when it is joined; nothing when tooling was recorded), the High fidelity line ("Qualifies: telemetry, web" or "Does not qualify: 1 of 2 families (web)") with the reasons, and the note "Observed client behaviour; not proof of AI involvement." (stand-alone texts, the note and the missing-data items, start with a capital). Corroborators use the engine's `classify_rules.CORROBORATOR` texts (`intel` is a CISA-listed address on the direct peer, never threat intelligence) |
| Anomalies session panel | *Reaction to failures* in the Classification section: three evidence lines (Pause after failures, Rephrased after a WAF block, Followed an error) with state words and values (the pause line gives the exact median up to 32 reactions; with more, the histogram bin of the median over all reactions, so it agrees with the 1–10 s share, e.g. "Median pause 2–4 s (74 WAF blocks or 403s; 73% in 1–10 s; CV 0.712); under 1 s: 83% of 66 reactions to successes, 27% after failures"; an older report without the bin falls back to "median of the first 32"), "Raised to medium by the reaction pattern and {corroborator}" when the effect is raised, "AI assistance suspected at low from this pattern alone (behaviour only): no external corroborator. Medium needs one." when it is behaviour only, the capped line, and "Family: {state}; observed client behaviour; not proof of AI involvement" |
| Anomalies table | the Execution column reads "AI suspected · low, behaviour only" for a behaviour-only low (as every other surface marks it) |
| Overview | in the Classification card: "Reaction pattern: N of M assessed sessions (pause n, rephrase n, follow n); raised AI suspicion in k" (followed by "; AI suspected at low from behaviour only in b" when b > 0), with *show them in Anomalies* (the `react: "fired"` filter) |
| Anomalies session panel, Execution box | the primary label; for an AI-suspected primary the bold line carries the confidence ("AI assistance suspected (low, behaviour only)") and the AI state is not repeated under it; otherwise the AI state follows on a second line |
| Settings | the classification thresholds table lists the `react_*` (including `react_fast_gap`, `react_slow_share` and `react_slow_delta`), `ai_reaction_mode` (`raise`, `strict`, `off`; set from the command line, not in the app) and `hifi_*` constants of the open run with their basis (fixed floors) |

Wording: the label is "Pause after failures"; "LLM-like pause band (1–10 s)" appears only in
explanations, next to "people pause longer and less regularly; scripts react in under a second".
Styles use existing CSS variables, chips and state marks keep a border in forced colours, and
there is no inline script or new inline style beyond the existing pattern.

### 28.3 Exports and the lookup

The downloads go through `download.js` as Blobs. The CSV and the lookup are CRLF and every cell
is formula-escaped; the IP list is LF and holds only single global addresses that are not
trusted, allow-listed (even in conflict), shared egress or shared by several clients. The lookup
is a file the user uploads (Settings → Lookups → Lookup table files); the app makes no REST call
and runs no `outputlookup`. splunk/README tells users not to register it as a
threat-intelligence source, because the next run would count it as a listing.

### 28.4 Privacy, memory and AppInspect

* Toasts, progress events, breadcrumbs and `localStorage` hold no address: the preset state is
  not persisted beyond the tab, and toasts give counts only.
* The shape hashes and samples never reach the page: the report carries only the derived block.
* Memory: `MEM.react` (4 400 B) is charged per REDUCE partition in `parts.fixed`
  (PERFORMANCE.md); the High-fidelity selection is memoised per report and holds at most the
  listed rows (up to 4 500).
* No `eval`, `new Function`, inline script or new REST endpoint; `av_scan.mjs` (default, `--demo`
  and `--repo`) passes, and synthetic payloads in tests are built from fragments.

### 28.5 Tests

`test/ui.test.mjs` and `test/allowlist_ui.test.mjs` (the preset, the columns, the exports, the
card, the session lines, an allow-list conflict never on the IP list), `test/hifi.test.mjs` and
`test/react.test.mjs` (the engine vectors), and the browser spec `test/browser/hifi.spec.cjs`
(section 16.4). Screenshots 44–47 come from `test/browser/shots_hifi.cjs` (1400 x 1000 at device
scale 2, written to `splunk/app/screenshot-*.png` and copied to `screenshots/`).

## 29. 0.1.7 in the app: Application Gateway, traffic features, ARTEX marks, KQL

The browser side of DESIGN.md section 31. The engine twins (`engine/marks.js`, `artex.js`,
`traffic.js`, `kql.js` and the 0.1.7 parts of `parser.js`, `waf.js`, `correlate.js`, `react.js`)
produce the same bytes as Python (splunk/PARITY.md). Nothing here changes a score, verdict,
ranking, campaign or label, and nothing is written to Splunk.

### 29.1 Model, RPC and ingest

* `ui/model/report.js`: `kqlExport` (the engine's `kql.js` export of the open report with its
  threat list and allow-list) and the ARTEX views from `ui/model/artex.js` (`artexView`: the
  `report.artex` tables filtered by campaign or by an address checked with `strictIp`;
  `artexLookup`: the `worker:` / `name:` queries parsed by `parseMarkQuery`; `ipArtex`;
  `artexOverview`), served as worker view methods (section 12). There is no REST endpoint.
* An engine run keeps `parse_stats` as a `Map`; the summary and Overview convert it to an object,
  so browser runs show the same source-coverage numbers as Python reports.
* Ingest: the AGW categories come with the generated web macros. The marks-only sources
  (`aks_audit`, `dns`) are **off by default** (DESIGN.md 31.7, R41): with the Settings switch on
  (`localStorage` `webprint:marksSources` = `1`, a flag only), the search uses
  `webprint_ir_extras_marks` / `webprint_ir_extras_marks_nocisa` and the census
  `webprint_extras_census_marks`; otherwise the 0.1.6 extras macros. `ingest/spl.js` and
  `splunk.js` take a `marks` option; the engine has `setMarksSources`.
* `tables.gen.json` `web_sources` comes from `catalogue.WEB_SOURCES` (adds `agw`, `agwf`).

### 29.2 Views

| Where | What |
|---|---|
| Workers (new tab after Campaigns, `views/workers.jsx`) | The *ARTEX marks* card ("Lead, not attribution; absence is not evidence", the counts line, the wording list and the CISA-versus-marks line "CISA indicators are rule-based and can raise a score; ARTEX marks beside them are leads only"), filters *Campaign* and *Address* (validated; an invalid address is refused, never searched), the KQL options and *KQL for these workers*. **Worker IDs**: ID (with its task), score, a confidence chip (`strong lead` / `lead`, a word and a border) with its reasons, addresses, hosts, sources, first and last seen, requests, campaign and an *Investigate* pivot; selecting a row opens the detail (why, not judged, addresses, hosts, sources, wording) and the host-layout line ("heuristic; not counted as AI tooling"). **Loot names** (worker, host, decoded path with `<user>`), **Self-naming tokens** (class, literals, sources, addresses, authorised mark), **Authorised testing** (cisa_authorized and IP allow-list hits, with the authorised note; the model moves `allowlisted` items there and out of the counts), **Benign context** (collapsed: a `<details>` element), **Generic prefixes** (low). The counts line also names `suppressed.relation_only` and `suppressed.back_tier`; *KQL for these workers* passes the Campaign / Address filter (`worker_ids`), so the file holds the listed workers only; the Investigate pivot works from the keyboard (the row's Enter / Space toggle ignores keys from the button). Sources of the worker-ID and self-naming features: Renzon Cruz, "ARTEX workers leave their ID on your machines" (24 Dec 2026) and "ARTEX leaves its name in your logs" (25 Dec 2026); Wiz, "Inside Agentic Offensive Frameworks: Intent IDs" (25 Nov 2026); evaluation data AIR-DS-2026-001 (Renzon Cruz, CC BY-NC 4.0, obtained by the user; nothing from it is in the repository) Empty state: "No worker-ID-like tokens in the ingested fields." with the sources not in this run and the SMB gap |
| Investigate | `worker:i<digits>` (validated `^i[0-9]{2,7}$`, excluded IDs refused with "common size or CPU name") and `name:<token>` (the token grammar, case ignored): the mark's summary, its addresses, their sessions, sources, campaigns, "Most of an agent's requests carry no name: the sessions below are everything these addresses did in the run." and the CISA note. The IP card gains **Traffic features** (UA state, repeated names, header set, S) and **ARTEX marks** (with the address's CISA ids beside them). These queries filter the loaded report; they generate no SPL and no KQL (R11) |
| Threat IPs | Columns **UA** (distinct / state), **Params (HPP)** (repeated, conflicting), **Header set** (rare / not logged) and **ARTEX** (workers, names, best confidence), sortable, only on 0.1.7 reports; Show filters *UA rotation* and *ARTEX marks*; worker IDs and name classes are searchable; a new *Export* menu with the KQL options (what, tables, look-back) and *KQL hunting queries (.kql)*, also in the High-fidelity bar. HPP titles never say "attack" |
| Overview | **Traffic features** card: distinct user agents per hour (spikes marked, "rose", never "new"; "short history" before six buckets), repeated parameter names, header-set coverage with the "not logged" notes. **ARTEX marks** card: workers by confidence, name classes, the lead wording and *Open Workers*. **Source coverage**: "not in this run" for a source with no rows ("(off in Settings)" for the marks-only sources in Splunk), the Application Gateway lines (formats `AGWAccessLogs / ApplicationGatewayAccessLog`, dropped layer-4 and internal rows, the join rate by transaction id, the WAF mode mix with "Detection: matches were not blocked", "Application Gateway logs whole seconds: ... not measured") and the pill "SMB share names not readable: gap" |
| Anomalies session panel | A **Traffic** block (user agents with the R29 note when react is withheld as `multi_client`, repeated parameters, header set, payload structure with its S state) and the S line in *Reaction to failures* ("Varied payload structure"), with the slot wording "payload adapts: varied structure (S) in place of rephrasing after blocks (P)." |
| AI fidelity card | S lines in *Fired*, *Not fired or contradicted* and *Missing data* (`few_payloads`, `pre_redacted`), the slot wording, and "Timestamps have 1-second resolution: ..." (`coarse_ts`) for AGW sessions |
| Campaigns | An **ARTEX** column, a marks section with the host-layout lines, *Open its workers* |
| Assets | Application Gateway resources get their own layer label (display only) |
| Data | *Run the AGW + ARTEX demo*: the second synthetic demo report (`docs/demo/data/agw/`), checked against the Python report (the parity badge reads "AGW + ARTEX demo identical to the Python engine"); the user's configuration and baseline are kept aside and put back |
| Settings | Read-only thresholds (`ua_*`, `hset_*`, `hpp_*`, `pv_*`, `worker_*`, `marks_*`), the KQL defaults, and the switch *Fetch AKS audit and DNS query logs for ARTEX marks* (off by default; "Marks-only: they never enter sessions, scores or the kill chain") |
| Labels | `labels.js` carries every new string and the AGW source labels; `CisaRules.jsx` `SOURCE_ORDER` adds `agw` and `agwf`. Nothing shares styling with "AI tooling recorded" |

### 29.3 The KQL download

`components/KqlExport.jsx` calls `ReportModel.kqlExport`, the engine's `kql.js`, so the file is
byte-identical to `webprint kql --report` with the same options (checked by
`test/v017_ui.test.mjs` for four option sets and by the browser specs). It downloads through
`download.js` as `<run>.webprint.kql`; the toast says "KQL file with N queries". `localStorage`
`webprint:kql` holds only the two option words (`lookback`, `tables`).

### 29.4 Privacy, memory and AppInspect

* No address, worker ID or token reaches `localStorage`, the URL, breadcrumbs, progress events or
  toasts (the Workers selection is in memory only); the browser specs check this.
* Memory: `MEM` version 4 (splunk/PERFORMANCE.md); the Workers tables hold at most the report's
  capped lists (500 IDs, 64 name classes).
* No `eval`, `new Function`, inline script or new REST endpoint; every regex is Python's source
  translated by `pyre.js` without the `v` flag (R45). `npm run gate` and `av_scan.mjs` (`--demo`,
  `--repo`) pass.

### 29.5 Tests and screenshots

`test/v017.test.mjs` (engine vectors), `test/v017_ui.test.mjs` (the views' model, the KQL
download text against the CLI), the `_marks` macro test in `target.test.mjs`, and the browser
specs `test/browser/workers.spec.cjs` and `traffic.spec.cjs` (the AGW demo, Workers, pivots,
KQL bytes against `webprint kql`, light, dark and forced colours at several widths, the storage
canaries). `ui_audit.cjs` covers the Workers entry. Screenshots 48-52 come from
`test/browser/shots_v017.cjs` (1440 x 1000 at device scale 2, the AGW + ARTEX demo, written to
`splunk/app/screenshot-*.png` and copied to `screenshots/`): the Workers view, the Overview
source coverage with the Application Gateway lines, Threat IPs with the traffic and ARTEX
columns, the Threat IPs Export menu with KQL, and the Investigate AI-fidelity card of the agent
address with the S line.

## 30. 0.1.8: baseline at scale (job path, quotas, sampling)

Goal: at 10-50M records per 7-day baseline, the build never crashes the tab, never exceeds its
memory budget and never fails on a 408/429; when the window fits, the result is exactly 0.1.7's.
The design record is `.wp-design/v018/design_final.md` (not in the repository); this section is
what was built. Measurements: PERFORMANCE.md "The Splunk job path" and "The guarded baseline
budget"; parity: PARITY.md "0.1.8 stage A/B/C"; docker: `docker/RESULTS.md` steps 5e and 5f.

### 30.1 The job path (`ingest/rest.js`, `source.js`, `splunk.js`)

* Every IR slice is a normal search job (`POST search/jobs`) with the app's own sid
  `webprint_ir_<nonce8>_<seq>_<attempt>`: the nonce is random per build, nothing else (no plan
  hash, no user, no window) goes into it, and the charset is validated. Settings: `ttl=600`,
  `auto_cancel=180`, `max_count` (at least 1.5 x the slice, at most the disk share).
* A lost dispatch reply (408, 502, 504, network) or "already exists" is answered by `GET
  search/jobs/<sid>`: never a second job. A 404 on a job is `job_expired` and re-runs the
  slice without spending an attempt.
* Results are paged as CSV bytes from `search/v2/jobs/<sid>/results` with an idle guard of 25 s
  and resume from the first undelivered row. Jobs are touched while paged; QUEUED jobs wait up
  to 600 s; a job stalled for 600 s is cancelled and queued again. Poll interval 0.75 s growing
  to 5 s.
* A finalized or truncated job is always **split and re-run** (docker J3: `cursorTime` of a
  finalized job is 1970-01-01 and its rows span the whole window, so a remainder fetch would
  lose rows). Rows reach the engine only per completed slice.
* The pad is fetched once per block: disjoint `_time` slices of `[a - pad, b + pad)`, each
  keeping the window `[a, b)` (Python: `ir fetch --edge-pad`).
* Back-off: one shared cool-down that grows across all workers and lets one probe request go
  first; Retry-After is a floor; a retry budget of 60 with one refunded per completed slice;
  adaptive concurrency (down on 429/503 or a slow queue, up after 5 clean slices); a failing
  slice is queued again in plan order and the build fails (scrubbed message) after 3 tries.
* Cleanup: every job is deleted on finish, failure and Cancel; cleanup touches only this
  build's nonce prefix. This applies to live and targeted slices too; the 0.1.7 export path
  remains only behind the ingest option `irJobs: false` (used by the docker J1 comparison).

### 30.2 Quotas (`ingest/quota.js`)

Read at run time from built-in endpoints only: `authentication/current-context` (user and
roles), `authorization/roles/<role>` (GET: `srchDiskQuota`, `srchJobsQuota`,
`cumulativeSrchJobsQuota`, `srchMaxTime` and their `imported_` values) and the user's own
`search/jobs` listing (searches running, disk held). The quota is the largest over the roles
and their imported roles (an imported value of 0 means "none"); `srchDiskQuota` is per user,
shared by all of the user's searches, not per job. A role that cannot be read (403 for
non-admins reading other roles) falls back to the admin defaults (10 000 MB, 50 searches) for
`admin`/`sc_admin`, else to the user defaults (100 MB, 3 searches). Role and user names are used
only inside request paths and never stored, planned, logged or shown.

`jobSizing` gives C = min(jobs - running - 1, 4) (and the cumulative quota), a disk share of
80 % of the free quota over C, and slice rows = min(1 000 000, disk share / 600 B, 64 MiB hold,
half of `srchMaxTime` at the measured rate), at least 5 000. A disk-quota refusal waits for the
build's own jobs, then fails with "Your Splunk search disk quota (N MB) is used by other
searches; free it or ask an admin".

### 30.3 Planner, budget and refusals (`ingest/plan.js`, `engine/memmodel.js`, `watchdog.js`)

* **Census model**: web rows (C - X) x k plus extras rows X x kx, from the hourly census, a 900 s
  census for sub-hour tiles, the k probe, the extras census and a kx probe. `fraction_bp` is
  the events in the chosen blocks over the window's events (independent of k).
* **Budget**: R1, a default Row budget (1 000 000) over a window that fits is exact (0.1.7's
  plan and SPL text). Otherwise the budget rises to max(B, ceil(total x min / 0.9)), capped at
  the Row budget maximum `rowsMax` (90 % of the rows `estimateBaseline` fits in the memory
  budget, in steps of 100 000). A typed budget is "user" and clamped to [100 000, rowsMax].
* **Tiles**: the ladder 12 h, 6 h, 3 h, 2 h, 1 h, 30 min, 15 min (UTC multiples, so 0.1.9's 6 h
  slices align); a tile needs (L + 2 x pad) / L <= 4 (pad 0 under the window clause) and
  sub-hour tiles need the fine census. Tiles fall into 14 strata (UTC weekday x half day) and
  are picked round-robin in a seeded shuffle; tiles ending after now - 3600 s are skipped;
  adjacent tiles merge into blocks.
* **Window clause** (`spl.windowWhere`, Python `ir.window_where`): integers only; on sampled web
  slices (`window_pushdown` "sampled" by default), so only the blocks' records leave Splunk.
  `macros.conf` is unchanged.
* **Refusals** before any IR search: `sample_below_min` (the best sample is below the minimum;
  the text names the newest whole days that would build), `sample_disabled` (minimum 100 %),
  `no_tile_fits`; at build time also `over_budget` (the preflight), `k_underestimated` (a
  second re-plan) and `append_sampled`.
* **k re-plan**: a DONE job's `resultCount` (before paging) and each web slice compare the
  measured rows with the plan; above 1.25 x while less than 25 % is fetched, the build aborts,
  deletes its jobs and re-plans once (census reused for 10 min).
* **Memory**: MEM version 5, `estimateBaseline` = fixed + state + runs + pool + max(held + map,
  join + state, post), counting every typed array; the baseline watchdog stops at 1.00 of the
  budget (detect keeps 1.15) and projects from the counters and the held bytes. 0.1.9: MEM
  version 6 (compact records): `liveRow` 615, `mapRow` 490, `reduceSession` 11 500 in the join
  term (join + max(state, reduce)); the held term charges one slice fewer (the head slice streams);
  `estimateSliced` and `rowsThatFitSliced` are in the model for the sliced build (PERFORMANCE.md
  "Compact records and the streamed head slice").

### 30.4 The sampling block, state and report

`{v: 1, method: "tiles", tile_s, blocks: [[a, b], ...], est_rows, total_rows, fraction_bp,
min_bp, strata: [covered, present], budget_rows}`: integers, lists of integers and one word,
so Python (`webprint/budget.py`) and JS (`engine/sampling.js`) print it identically. A sampled
state is format 3 with the block (an exact state stays format 2); `report.sampling.baseline`
comes from the state, never on a cold run; the LLM prompt carries "Baseline: sampled N %
(time blocks of L, C of P periods); scores compare with this sample." and the KQL file
"// baseline: sampled N % (time blocks)". `method` admits `"entity"` later (0.1.10) without a
change to the badge, the report or the exports.

### 30.5 UI

* **Settings**: *Baseline sample minimum* (1-100 %, default 2; `localStorage`
  `webprint:sampleMinPct`, a number, the default not stored). The refusal card's "Lower the
  minimum" applies to the page load only.
* **Data, Baseline card**: Row budget with `max` = rowsMax and the hint; the plan text (records,
  k, budget, tiles, fraction, strata, "a time-block sample") and the quota line ("Splunk quota
  (your roles): 3 searches, 100 MB of search disk; 2 searches at a time."); the refusal card
  (`plan-refused`, `data-code`) with "Use the newest N days", "Lower the minimum", "Raise the
  Row budget", "Memory settings" (focus moves to it, Escape closes it); the *Sampled N %* badge
  and the Python disclosure; Append disabled with its reason.
* **Header pill** (`SampledBadge.jsx`): the open run's `report.sampling.baseline`, or with no run
  the baseline in use; a button with a popover (tiles, exact bp, strata, cut sessions, the 1-3 %
  caveat); not dismissible. **CapabilityBanner** has a fixed `baseline-sampled` line.
* **Exports**: `exportName` adds `.sampled-N.Npct` before `.csv`/`.png`; JSON, JSONL, KQL and the
  state carry the block inside.
* **Job panel**: the fetch line "Slice i of n · rows of about N rows · MB" with the ETA leading
  the rate line below it (the 360 px panel cuts longer lines; the counts line's title keeps the
  whole text); Details: searches running (limit; quota N searches, MB), queued, waits (fixed
  codes: Splunk busy, unavailable, timed out, waiting for a search slot, no data from Splunk,
  network error), retries, split slices, k, rows/s. The build's done line adds "sampled N %".
* **Progress fields** (`collect.js`): `sub.plan` from an allowlist (quota diskMB, jobs, source
  word, concurrency; totalRows, fractionBp, tileS, strata) and `sub.fetch` (slice, rows,
  rowsEst, bytes, etaS, rate, jobs, retries, waits, finalized, truncated, requeued, k): numbers
  and fixed words only; Splunk text passes `ingest/scrub.js` (IPv4/IPv6, `cidrmatch`, `TERM`
  -> `[address]`).

### 30.6 Privacy, AppInspect, tests and screenshots

* Built-in splunkd endpoints only (APPINSPECT.md "0.1.8"); no new conf file, macro, custom REST
  endpoint, eval, `new Function` or inline script. No address in progress, toasts, breadcrumbs
  or `localStorage` (the specs check every tick). No OPFS use in 0.1.8.
* Node and Chromium give the same canonical state digest (`engine/statedigest.js`,
  `webprint/statedigest.py`, PARITY.md "0.1.8 stage C").
* Tests: `test/jobs.test.mjs`, `quota.test.mjs`, `budget.test.mjs`, `statedigest.test.mjs`,
  `sampled_ui.test.mjs`; browser `baseline_budget.spec.cjs`, `statedigest.spec.cjs`,
  `memory.spec.cjs`; Python `tests/test_budget.py`, `test_statedigest.py`, `test_ir.py`;
  docker `jobs_e2e.mjs`, `budget_e2e.mjs`; the mock Splunk `test/mock/mocksplunk.mjs` with
  `tools/bl_scale.mjs`, `bl_parity.mjs`, `bl_chromium.cjs`.
* Screenshots 53-57 come from `test/browser/shots_v018.cjs` (1440 x 1000 at device scale 2,
  the mock Splunk: a week of 500 000 events x k = 10, a plain user, a 0.6 GB budget; written to
  `splunk/app/screenshot-*.png` and copied to `screenshots/`): the Baseline card with a
  sampled baseline, the refusal card at a 90 % minimum, the job panel mid-fetch, Overview with
  the pill's popover, and the Settings minimum.

## 31. 0.1.9: baseline in slices (compact records, cells, resume, the slice cache)

0.1.9 builds a Splunk baseline in 6 h UTC cells and keeps the finished cells in this browser, so a
build resumes, the next day's build fetches only the new cells, and a window of up to 6M records
is built exactly. The merged state is the one-shot's, byte for byte (PARITY.md). The details are
in section 7.4 ("Compact records", "Sliced baseline build", "Stored cells, resume and reuse",
"The sliced build in the UI"); this section is the map.

### 31.1 The pieces

| Piece | Where | What it does |
|---|---|---|
| Compact records | `engine/compact.js` (`RecStore`, `StrTab`, `CShuffle`) | records between MAP and REDUCE as tagged u32 words in paged typed arrays, strings interned (64 shards, each below 2^24 ids, 2^29 in all; past it `compact_limit`); `take` sorts by the comparators' order, never by intern id; the join store is freed after the b-join, the shuffle after REDUCE |
| Streamed head slice | `ingest/collect.js`, `ingest/source.js` | the earliest slice not yet handed on is parsed as it arrives, behind a MAP checkpoint a retry undoes |
| Cell plan | `ingest/plan.js` `cellPlan` | the plan cut on the 6 h UTC grid (sub-cells from the census only, above 1.5M rows; a sampled plan's tiles split per cell); each cell piece keeps the records of `[p0 - pad, p1 + pad)` whose record time is in `[p0, p1)` (D1), with the window clause in the search (D2) |
| Cell build and carry | `engine/sliced.js` `CellBuilder`, `correlate.js` `BSweep` | MAP, the T join (groups whose newest item is within J = max(600, join_ttl + 60) s of the cell end are carried), the B sweep (open facts, pending requests, unswept records carried), REDUCE up to the cut B, the sessions that may still grow carried |
| Join-span guard | `sliced.js` `SlicedBuild` | a reference that recurs after its group closed restarts from the cell that closed it with the key kept open (at most 3 restarts, 64 keys); a key that would pin the carry (R6), or more restarts, builds the same plan in one piece (`join_span_oneshot`; re-planned within the one-shot's maximum if needed: `join_span_resampled`) |
| Finalize | `sliced.js` | the partials merged partition by partition in the one-shot's order, then the one-shot's stages; checked against the real session count (`mem_finalize`, a refusal card offering a sample) |
| Store | `engine/partials.js` | per cell a `.wpp` (partial) and a `.wpk` (carry out) under `webprint/1/u-<hash>/blcache/<baseline>/`, blocks gzip level 1 with a sha256 each, written through `.tmp` and renamed; `manifest.json` last; a corrupt block refetches only its cell; without OPFS a memory store for the one build (D3) |
| Reuse | `partials.js`, `sliced.js` | a cell is reused when its key (versions, result settings, partitions, J, grid, pad, sources, the macros digest, the cell's bounds and pieces; never the window), its census signature and its carry in match and it is sealed or written by this job; day-start cells also keep a fresh variant; a carry that differs only in what the heads need is rebased |
| Jobs and resume | `engine/index.js`, `compute/jobs.js` | a build is a job (`plan`, `cell:i`, `flush`, `finalize`, with `plan.json`); `resume` continues a stopped or killed build from its plan and stored cells; a job older than 24 h (`RESUME_MAX_S`) is built again, reusing its cells; a Web Lock per baseline name keeps two tabs from building one baseline (R19) |
| Lifetime and quota | `partials.js`, `worker/host.js` | entries live 48 h after their last use (Settings 0-336 h, `webprint:blCacheTtlH`; 0: only to resume) and at most the window plus that from when they were built; swept at init, hourly and on a Settings change; a write keeps the origin within 0.8 x quota - 64 MiB, evicting expired entries, then other baselines least recently used, then this cache's unused entries; still short: `cache_full`, the rest in memory |
| Memory model | `engine/memmodel.js` (MEM 6), `engine/watchdog.js` | the sliced estimate; the Row budget maximum min(6M, 90 % of `rowsThatFitSliced`), the default sample min(that, 3M) (D6, D7); `sessions_replan` between 10 % and 25 % of the cells |
| UI | `ui/model/sliced.js`, `ui/views/data.jsx`, `settings.jsx`, `components/Progress.jsx` | Plan's slice sentence (`cachePreview`), the resume banner (re-asked every 3 s while another tab holds the lock, which also covers the moment after a reload when the old page's lock is not yet released), the job panel's slice line (two lines kept, so it never truncates or shifts) and carry line, the Slice cache column with Clear cache and Delete, the Settings card |
| Python twin | `webprint/sliced.py`, `treecodec.py` | the same cells and state (`ir run --baseline-days`, `--partials`, `ir fetch --cells`; top-level DESIGN.md section 33) |

### 31.2 Privacy and AppInspect

* The stored cells hold entity IP addresses. They live only in OPFS under the user's directory
  (file names are hex keys, manifests and `job.json`/`plan.json` hold numbers, hex and the
  checked baseline name), expire with the lifetime, and go with Delete baseline, Clear cache,
  Clear all stored slices, Clear my data and quota eviction. `localStorage` gains only
  `webprint:blCacheTtlH` (a number). Progress, toasts, the job panel, job errors (scrubbed) and
  the fallback facts carry numbers and fixed words only (`sliced.spec.cjs` checks each tick,
  the OPFS JSON and the file names).
* Built-in splunkd endpoints only: 0.1.9 adds reads of the app's macros (`data/macros`, else
  `configs/conf-macros`) for the cache key; a role that cannot read them turns cross-build
  reuse off (`cache_off_macros`) and resume still works. No new conf file, macro, custom REST
  endpoint, `eval`, `new Function` or inline script; fflate (MIT) is bundled for gzip
  (APPINSPECT.md "0.1.9").

### 31.3 Tests and screenshots

* Node: `test/compact.test.mjs`, `sliced.test.mjs`, `order_independence.test.mjs`,
  `sliced_mock.test.mjs`, `partials.test.mjs`, `cache.test.mjs`, `sliced_vectors.test.mjs`,
  `sliced_ui.test.mjs`; Chromium `test/browser/sliced.spec.cjs`; Python `tests/test_sliced.py`
  (with the 1M case, slow); docker step 5g (`splunk/docker/sliced_e2e.mjs`).
* Screenshots 58-62 come from `test/browser/shots_v019.cjs` (1440 x 1000 at device scale 2, the
  mock Splunk: a week of 140 000 events with unique references, admin; written to
  `splunk/app/screenshot-*.png` and copied to `screenshots/`): the plan of "default" one day on
  (8 of 12 slices stored, 4 fetched), the resume offer after a reload killed a build of
  "weekly" after 5 of 12 slices, the job panel of the 12-slice build mid-way, the saved
  baselines with the Slice cache column and the Delete dialog, and the Settings card.
