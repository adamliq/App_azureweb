# webprint Splunk app: browser engine performance

This document covers the in-browser pipeline at scale, measured on 2026-12-17:

* ingest, the engine stages, the vector store, search, clustering, the views and the UI;
* per stage and per rung of the compute ladder;
* before and after a round of hot-path work.

Every number here was measured on the machine below. Where something was not measured, or a
target was missed, this document says so. Nothing is rounded up.

The GPU rung ran on SwiftShader, which emulates a GPU on the CPU. Its numbers tell you nothing
about a real GPU. See "What a real GPU would change".

## Machine and commands

| | |
|---|---|
| CPU | Intel Xeon @ 2.30 GHz, 4 vCPU (VM) |
| RAM | 16 GB |
| Browser | Chrome for Testing 158.0.8127.88, headless |
| GPU | none. WebGPU ran through SwiftShader (`--enable-unsafe-webgpu --enable-features=Vulkan --use-angle=swiftshader --use-webgpu-adapter=swiftshader`), which gives a fallback adapter (`isFallback: true`) |
| Node | v22.23.5 |
| Pool | P = 3 (cores - 1) |

Run these from `splunk/ui/`. The input is a synthetic estate (`webprint synth --scale`)
projected to IR. Generated data goes in a scratch folder and is never committed.

```
bench/gen_ir.sh 1000000 /scratch/big --split          # baseline/live IR + config.json
node build.mjs && node build.mjs --harness
node --expose-gc bench/engine_bench.mjs --dir /scratch/big/1000000 --json out.json   # Node, no browser
node bench/pipeline_bench.cjs --data /scratch/big/1000000 --rung js --json out.json  # Chromium, per stage + memory
node bench/ui_bench.cjs --data /scratch/big/1000000 --json out.json                  # real page, analyst walk
node bench/browser_bench.cjs --rows 200000 --queries 2000 --big 1000000 --links 20000  # store, search, reload
node bench/kernel_bench.mjs
```

`--rung` accepts auto, gpu, wasm, js, single or main.

`pipeline_bench.cjs` takes its stage times from the engine's own progress events and samples
memory every 250 ms. It records:

* the JS heap of every worker, through CDP `Runtime.getHeapUsage`;
* the RSS of the renderer processes, from `/proc`;
* long tasks, Long Animation Frames and a 50 ms heartbeat on the page thread.

It loads the same bundle that ships in the `.spl`.

`ui_bench.cjs` drives the real page (`test/browser/dist`, the same bundle as the app). It
measures:

* Event Timing per click, which is what INP is built from;
* Long Animation Frames;
* DOM size.

The raw store results are in `splunk/ui/bench/results/2026-12-17.json`.

## The data

| Records (requests, both windows) | IR input (gzip) | Baseline window | Live window | Sessions (live) | Anomalies |
|---|---|---|---|---|---|
| 300 000 | 24 MB | ~150 000 requests | ~150 000 requests | 6 005 | 3 643 |
| 1 000 000 | 73 MB | ~500 000 requests | ~500 000 requests | 16 801 | 10 382 |
| 1 500 000 | 108 MB | ~750 000 requests | ~750 000 requests | 24 654 | 15 632 |
| 2 000 000 | 143 MB | ~1 000 000 requests | ~1 000 000 requests | (did not finish in the browser) | |

The synthetic estate averages about 30 requests per session. Real estates vary: crawlers and
APIs make long sessions, and casual visitors make short ones. Size your windows by
**requests**, because requests drive memory, and convert to sessions with your own ratio.

## Before and after

All runs are in Chromium, 1 000 000 records, on the js rung (forced so that the two runs are
comparable), with the same harness and data.

| Stage | Before | After | Change |
|---|---|---|---|
| buildBaseline: read + parse + MAP + JOIN + REDUCE | 27.7 s (read 4.3 + aggregate 23.4) | 12.8 s (streamed read+MAP 7.6 + JOIN/REDUCE 5.2) | -54% |
| buildBaseline: fingerprint, embed, store, patterns | 4.1 s | 3.1 s | |
| **buildBaseline total** | **31.9 s** | **15.9 s** | **-50%** |
| tune (5 000 queries) | 0.3 s | 0.3 s | |
| detect: read + parse + MAP + JOIN + REDUCE | 29.9 s (4.6 + 25.3) | 13.9 s (8.3 + 5.6) | -54% |
| detect: fingerprint | 2.0 s | 1.7 s | |
| detect: neighbours | 0.8 s | 0.9 s | |
| detect: clusters (links) | 4.0 s | 1.8 s | -55% |
| detect: patterns | 1.8 s | 1.3 s | |
| **detect total** | **38.5 s** | **19.5 s** | **-49%** |
| export canonical report (167 MB) | 5.3 s | 4.4 s | |
| **Whole run (fetch to export)** | **76.4 s** | **40.4 s** | **-47%** |
| Peak worker JS heap | 2 420 MB | 2 263 MB | -7% |
| Peak renderer RSS | 4 085 MB | 3 060 MB | -25% |
| Report sha256 | `9c43ffc4...` | `9c43ffc4...` | identical |

The comparison was repeated on each side. The second runs gave a before total of 66.5 s and an
after total of 47.3 s. The second after run was perturbed by a data generator running in
parallel. Its peak heap was 1 623 MB and its RSS 2 692 MB. Expect run-to-run noise of about
±10% on this VM.

At 300 000 records (js rung):

| | Before | After |
|---|---|---|
| buildBaseline | 9.5 s | 6.9 s |
| detect | 14.2 s | 7.7 s |
| Whole run | 26.0 s | 16.8 s |
| Peak worker heap | 1 192 MB | 660 MB |
| Peak renderer RSS | 2 206 MB | 1 427 MB |
| Report sha256 | `358ff644...` | identical |

At 1 500 000 records (about 750 000 requests per window), the before build crashed the
renderer ("Target crashed") in the live window. The after build completes:

* whole run: 63 s;
* buildBaseline: 23.9 s;
* detect: 30.9 s;
* export: 7.5 s;
* peak worker heap: 2 515 MB;
* peak renderer RSS: 3 794 MB.

The report sha256 at 1.5M is `40d79d44...`.

Parity is checked by the sha256 of the canonical report export. It is identical on every run
at each size: Node bench and browser, every rung, and before and after. Python parity was
checked separately. The Docker end-to-end run (`splunk/docker/RESULTS.md`) compares the
browser report byte for byte with the Python engine's report on the same SPL output, on all
six rungs. All six match.

## Per rung (after, 1 000 000 records)

| Rung | buildBaseline | tune | detect | Whole run | Notes |
|---|---|---|---|---|---|
| gpu (SwiftShader) | 14.4 s | 2.1 s | 33.9 s (neighbours 7.0, clusters 10.6) | 54.7 s | peak heap 1 610 MB |
| wasm | 17.7 s | 0.3 s | 22.1 s | 45.2 s | |
| js | 15.3 s | 0.3 s | 19.0 s | 39.0 s | |
| single | 15.3 s | 0.3 s | 21.9 s | 43.2 s | |
| main | 16.3 s | 0.3 s | 21.6 s | 42.8 s | page thread busy, see "UI responsiveness" |
| auto (chose wasm) | 19.0 s | 0.3 s | 21.8 s | 46.9 s | start-up benchmark: wasm 31.6 ms, js 33.9, single 38.7, gpu 765 |

The rungs are within noise of each other for buildBaseline and most of detect. The reason is
the stages each part runs:

* Ingest, MAP, JOIN, REDUCE and fingerprinting run in the engine worker on every rung.
* The rung only changes neighbour search, links and tune scoring.
* At these sizes, neighbour search and links are a few seconds of a forty-second run.

A rung changes **speed** on the search-heavy stages. It does not change **memory**: the
aggregates live in the engine worker whatever the rung.

The GPU rung is slower here for two reasons. SwiftShader runs the GPU code on the CPU. Every
candidate is then re-scored exactly on the CPU. The fix in this round (see below) reduced the
GPU rung's detect clusters stage from 16.7 s to 10.6 s, and its peak heap from 3 257 MB to
1 610 MB.

## Node engine (`engine_bench.mjs`, 1 000 000 records, after)

| Stage | ms | Heap after |
|---|---|---|
| buildBaseline | 22 125 (read+MAP 11 508, aggregate 7 024, fingerprint 1 287, embed 546, store 64, patterns 1 695) | 257 MB |
| tune | 592 | 257 MB |
| detect | 29 845 (read+MAP 11 826, aggregate 7 884, fingerprint 2 201, neighbours 2 747, clusters 2 979, patterns 2 207) | 912 MB |
| export | 6 191 | 1 207 MB |

The run took 55-60 s in total. The report sha256 is `9c43ffc4...`, the same as the browser.

Node is slower than Chromium here. Node decompresses gzip with `zlib` on one thread. The
browser streams the input through `DecompressionStream`.

A CPU profile of the remaining time breaks down as:

* garbage collection: about 14%;
* the CSV scanner;
* network lookups;
* the T-JOIN;
* JSON dumps for the canonical report.

With `--max-old-space-size=2500`, Node also completes 2 000 000 records in 124 s (detect
60.7 s, export 20.2 s). The browser does not, as the next section explains.

## Memory, and why there is a ceiling

Chromium runs the page and all its workers in one renderer process. With pointer compression,
**all the isolates in a renderer share one 4 GB heap reservation**. A test showed this:

* one worker that allocates until it crashes dies at about 4 000 MB;
* two such workers die at about 2 000 MB each.

So the engine worker, the pool workers, the render worker and the page share about 4 GB of JS
heap. Typed arrays and WASM memory are outside that limit, but the JS objects of the
aggregates are inside it.

Measured peaks after the hot-path round (2026-12-17; the memory guard's figures below replace
them):

| Records (requests per window) | Peak worker heap | Peak renderer RSS | Outcome |
|---|---|---|---|
| 300 000 (~150 000) | 660 MB | 1.4 GB | completes |
| 1 000 000 (~500 000) | 1.6-2.3 GB | 2.7-3.1 GB | completes |
| 1 500 000 (~750 000) | 2.5 GB | 3.8 GB | completes (crashed before this round) |
| 2 000 000 (~1 000 000) | | | renderer crashes late in detect (last stage "patterns"), before and after |

After the memory work (Chromium, `pipeline_bench.cjs --rung js --no-export`, one Analyse after
baseline and tune; live rows are web plus extras):

| Records | Live rows | Sessions | Peak worker heap | Peak renderer RSS | Total time | Outcome |
|---|---|---|---|---|---|---|
| 300 000 | 196 253 | 6 005 | 430 MB | 856 MB | 16.0 s | completes |
| 1 000 000 | 547 980 | 16 801 | 964 MB | 1 619 MB | 44.7 s | completes |
| 1 500 000 | 799 237 | 24 654 | 1 275 MB | 2 335 MB | 61.0 s | completes |
| 2 000 000 | 1 050 487 | 31 798 | 1 683 MB | 3 133 MB | 79.3 s | completes (crashed before); over the live limit, so only after "run anyway" |

The heap peaks during detect (the ingest, fingerprinting or the results). At that point the
baseline (store, fingerprints, patterns) and the live window's sessions, aggregates and report
are all held at once. The analyst's own machine also needs memory for the OS, the other tabs and
Splunk Web; see "Sizing guidance".

## Memory guard

An out-of-memory in a tab cannot be caught: the renderer dies and takes the page with it. So
the guard works from estimates **before** the memory is used. It has three parts.

* **Preflight and the live limit (S2/S3).** For a live or targeted window, `SplunkSource.plan()` first runs a **k probe**
  (`` `webprint_base` | head 2000 | streamstats count as wp_ev | `webprint_records` | stats count as records dc(wp_ev) as events ``).
  The census counts Event Hub *events*, but the IR search expands each event into its *records*,
  so k = records/event. Before this change k was never measured, and a "1M-row" plan could be
  tens of millions of rows. The probe's k becomes `rowsPerEvent` of the plan. For live and
  targeted plans the extras census is counted too. `collect()` then asks the preflight, before
  any fetch, and refuses with a `MemoryGuardError` ("over_limit" above **750 000 live rows**,
  "over_budget" above the device budget). The Data view shows the choices: shorten the window
  (the newest or the first hours that fit, from the census), analyse one IP, the Python CLI
  command, or run anyway after typing "run anyway". A failed probe warns `k_probe` and plans
  with k = 1, as before. A baseline plan runs no probe and plans with one row per census event
  (or the k measured from an earlier fetch of the session), as before the guard, so the default
  baseline sample, its plan id and blocks, are unchanged; a live plan's k does not carry over to it.
* **Watchdog (S4).** During the run, `Watchdog` projects the peak from what has arrived (rows
  and bytes per fetch chunk, records while parsing, sessions after REDUCE, results before the
  build) and stops the job above 1.15x the budget (or 1.25x the live limit). It aborts the
  fetch through an `AbortController` chained to the job's own. After the first slice it
  re-checks k against the census (warning `estimate_revised` when they differ by more than
  1.5x). After the pattern pass it stops only when that pass is read-only, so a stopped run never
  leaves the state half-changed. The job panel says "Stopped before running out of memory
  during <stage>". A breadcrumb in localStorage (`webprint:lastJob`, no addresses: the op,
  stage, rows, sessions, window, estimate) is written at each stage and cleared when the job
  ends. If the tab dies, the next load shows "did not finish during <stage>".
* **Release earlier runs (S5) and drop the parts (O3).** An Analyse keeps only the newest run
  (two after it), except context runs whose post-pass is still pending. Nothing is released
  before the preflight has passed, so a refused window changes no run. With browser storage, the
  runs beyond that are moved there once the window is accepted (before the fetch or the file
  read), and if the run is then stopped (the watchdog, a cancel, an error) they are read back, so
  the runs and the open run are as they were. Without storage (the "memory" rung: private
  browsing, blocked storage) a run is released only after the Analyse has succeeded, and the
  guard counts the earlier runs as still in memory until then. A released run is listed as a stub, and opening it says so (`RunReleased`). `api.js` keeps
  its own reports as before. `run.parts` is dropped after fingerprinting when the run does not
  learn. Neither changes a report's bytes (the demo shas are unchanged).

The budget is `min(cage 3.2 GiB, deviceMemory x 0.35 GiB, jsHeapSizeLimit x 0.8)`, or 2 GiB
when the browser reports neither. Settings can override it. Above 70% of it the Data view
warns and offers "Analyse, keep one run". The model is `MEM` in `src/engine/memmodel.js`,
calibrated with `bench/pipeline_bench.cjs` in Chromium (js rung, P=3, no export). Version 2
(this table) was fitted after the Tier 2 fixes below, which left version 1 up to 1.5x too high:

| Constant | Version 2 | Version 1 | What it is |
|---|---|---|---|
| fixed | 96 MiB | 32 MiB | the engine worker after boot and baseline+tune (garbage not yet collected included) |
| liveRow | 1 200 B | 1 900 B | one live IR row at the detect peak (MAP, JOIN, fingerprint), at 525 B/row |
| liveByte / textByte | 2 / 1.15 | 2 / 1.15 | scaling for wider rows; the fetched text while it is held |
| mapRow | 600 B | 900 B | MAP output per row while the text is still held |
| session / sessionNoDetail | 15 000 / 8 000 B | the same | one live session in a kept report |
| baseSession / learnSession | 2 500 B | the same | one baseline session held; the growth per learned one |
| poolWorker | 8 MiB | the same | one pool worker's own heap |

Model against measurement (peak worker heap, the bench IR, 525 B/row):

| Records | Live rows | Sessions | Version 1 | Version 2 | Measured |
|---|---|---|---|---|---|
| 300 000 | 196 253 | 6 005 | 510 MiB | 443 MiB (x1.03) | 430 MB |
| 1 000 000 | 547 980 | 16 801 | 1 328 MiB | 1 026 MiB (x1.06) | 964 MB |
| 1 500 000 | 799 237 | 24 654 | 1 913 MiB | 1 444 MiB (x1.13) | 1 275 MB |
| 2 000 000 | 1 050 487 | 31 798 | 2 488 MiB | 1 851 MiB (x1.10) | 1 683 MB |

The model covers Analyse, not an export after it: Export JSON at 1M peaked at 1 070, 1 077 and
1 143 MB in three runs (at the end of detect, the results stage, or in the export: where the
garbage collector runs decides it), about the model's figure. `test/memmodel.test.mjs` checks
that version 2 stays between 1.0x and 1.2x of these four measurements. What fits in one Analyse
(`rowsThatFit`, the 1M bench's sessions per row and baseline): 805 000 live rows at a 4 GB
device's budget (1.4 GiB), 1.19M at the default 2 GiB, 1.71M at an 8 GB device's 2.8 GiB. The
750 000-row live limit is now the bound on most machines.

Before and after (Chromium, `pipeline_bench.cjs --rung js --no-export`, one Analyse after
baseline and tune; base = 7342317):

| Case | Worker heap before | after | Renderer RSS before | after |
|---|---|---|---|---|
| 300 000 | 450 MB | 395 MB | 868 MB | 811 MB |
| 1 000 000 | 1 309 MB | 1 227 MB | 1 943 MB | 1 767 MB |
| 1 500 000 | 2 018 MB | 1 901 MB | 2 784 MB | 2 758 MB |
| 1 000 000, three Analyses | 2 518 MB | 2 488 MB | 3 701 MB | 3 664 MB |
| 1 000 000, three Analyses, `--gc` | 1 716 MB | 1 625 MB | 2 772 MB | 2 176 MB |

Retained worker heap after garbage collection (`--gc`), after baseline+tune and after each of
three Analyses at 1M: before 42, 318, 569, **822** MB; after 42, 318, 569, **570** MB. The third
Analyse no longer adds a run. The single-run peak falls by about 6% (O3). The guard itself
does not lower the peak: it refuses or stops the windows that would not fit.

T-MEM (`test/memory.test.mjs`, `bench/mem_fit.mjs`) runs baseline, tune, Analyse and the
canonical export on the 100 000-record bench IR in a Node main isolate with
`--max-old-space-size` at the ceiling in `test/fixtures/mem_ceiling.json` (512 MB; the minimum
measured is 464 MB, before and after). It checks the golden sha, and that three Analyses keep
the retained heap within 10% (Node: 200, 287, 287 MB after; 200, 286, 373 MB before).

### Streamed exports (O-EXP, O1)

An export used to be one string of the whole report (`JSON.stringify(rep, null, 1)` for "Export
JSON", a joined JSONL for "Results JSONL", `pyjson.dumps` for the canonical report) plus its UTF-8
copy for the download. Now `src/engine/jsonout.js` writes the same text in pieces of about 1 MB,
each encoded at once into a Blob part (outside the JS heap) or into an incremental SHA-256
(`hash.js` `Sha256`). `stringifyChunks` gives exactly `JSON.stringify(v, null, indent)` (walked
down to small subtrees, which JSON.stringify writes and are re-indented; property-tested against
JSON.stringify, Maps, typed arrays, `toJSON` keys, boxed values and surrogate pairs split between
pieces included). `pyjson.dumpsChunks` / `canonicalChunks` are `dumps` / `canonical` as a stream,
folded every 65 536 tokens; `dumps()` still returns a string for its other callers. `exportRun`
takes an additive `as`: "text" (default, as before), "blob" (json, jsonl, canonical) or "sha256"
(canonical: the digest is made in the worker, so the demo badge gets only the hex string). The
Anomalies view asks for Blobs, the demo for the digest. The bytes and digests are unchanged
(1M: json `a927bddd`, jsonl `65fac43e`, canonical `c519d289`; 1.5M: json `3dfa7a73`).

Chromium, `pipeline_bench.cjs --rung js --export-format F --export-as A`, one Analyse after
baseline and tune, then the views and the export (base = 01db58d). The export stage is the
engine's last ("detect/undefined" in the bench's per-stage peaks):

| Case | Export stage, worker heap before | after | Renderer RSS before | after | Export time before | after |
|---|---|---|---|---|---|---|
| 1M canonical (demo digest; before: text, digested in the page) | 1 764 MB | 1 477 MB (sha256) | 3 289 MB | 2 171 MB | 6.3 s | 5.5 s |
| 1M canonical as a Blob | 1 764 MB | 1 501 MB | 3 289 MB | 2 327 MB | 6.3 s | 4.1 s |
| 1M Export JSON | 1 934 MB | 1 472 MB | 2 922 MB | 2 380 MB | 2.5 s | 3.0 s |
| 1M Results JSONL (whole-run peak) | 1 205 MB | 1 266 MB | 2 070 MB | 1 812 MB | 0.8 s | 0.9 s |
| 1.5M canonical | **renderer crashed** in the export | 1 898 MB (sha256) | crashed at 3 853 MB | 2 693 MB | | 7.1 s |
| 1.5M Export JSON | 2 653 MB | 2 031 MB | 3 833 MB | 3 357 MB | 3.2 s | 3.7 s |

The JSONL text is small (one line per session, no indent), so its run is set by detect; the
difference there is run-to-run noise. At 1.5M the canonical export no longer kills the tab, and every export now stays below the
detect peak in the worker heap. T-MEM (Node, 100k, baseline + tune + Analyse + canonical export):
the smallest old space that fits falls from 464 MB to **254 MB**, the same as without the
export (259 MB at 01db58d), so the export is no longer the ceiling; the T-MEM ceiling is now
320 MB.

### Flat, interned text cells (O2)

A cell the IR reader cuts out of a text piece is a V8 *sliced string* (13 characters or more):
it keeps the whole piece alive for as long as the record is held (48.8 of 50.2 MB of the sliced
strings at 100k live rows pinned their ~17 KB parent text). `recordOf` now takes an `Interner`,
one per ingest: every text cell of 13+ characters is either interned (one flat copy per distinct
value, shared: resource ids, user agents, hosts; a slot's last value is checked first) or copied
flat (`JSON.parse(JSON.stringify(s))`, the copy that V8 always makes sequential), for slots
whose first 512 values are mostly new (tracking references, times). The table holds at most
65 536 values and is cleared when full. Typed cells are already new strings (JSON.parse copies).
Only string identity changes, so records and reports are the same (records compared with and
without the table on the demo IR; the demo and bench shas are unchanged).

Chromium, `pipeline_bench.cjs --rung js`, one Analyse after baseline and tune (before = O-EXP):

| Case | Peak worker heap before | after | Peak renderer RSS before | after | Total time before | after |
|---|---|---|---|---|---|---|
| 1M, Export JSON (Blob) | 1 472 MB | **982 MB** | 2 380 MB | 2 123 MB | 47.1 s | 48.7 s |
| 1M, canonical digest | 1 477 MB | **960 MB** | 2 171 MB | 1 823 MB | 47.6 s | 49.7 s |
| 1.5M, Export JSON (Blob) | 2 031 MB | **1 268 MB** | 3 357 MB | 2 394 MB | 66.5 s | 73.0 s |
| 1.5M, no export (two runs each) | 2 008 / 2 007 MB | **1 259 / 1 286 MB** | 2 818 / 2 840 MB | 2 382 / 2 387 MB | 63.0 / 63.8 s | 66.2 / 65.1 s |

Peaks per stage fall most where records are held: 1M buildBaseline ingest 560 -> 356 MB, JOIN
787 -> 530 MB, REDUCE 930 -> 511 MB; detect JOIN 895 -> 627 MB, fingerprint 1 287 -> 982 MB.
The peak is now the detect ingest (fetched text plus records) or fingerprinting. The time gate
(+5%) holds: the reader alone is about 13% slower (Node, 500 160 baseline rows: 2.7 -> 3.1 s,
four runs each), the whole run about 3-4% (1.5M, two runs each; single runs vary by more).
Node T-MEM: the smallest old space falls from 254 to **170 MB** (ceiling now 224 MB); the heap
retained after baseline+tune and three Analyses falls from 53, 200, 287, 288 MB to 27, 126,
213, 214 MB.

### Streaming collect and smaller live slices (O4)

On the Splunk path `collect()` used to hold every fetched chunk of the window as text, and
parsing started after the last slice. Now each chunk is kept as a `Uint8Array` (outside the JS
heap) until its slice and every earlier slice are done, then decoded and parsed (`collect({onText})`;
`runPlan({onOrdered, wait})` hands finished slices on in plan order). Records, their order and
the report are those of the buffered path (tested with slices finishing out of order, a retried
slice and a slice split after Splunk finalized it). Live slices are now about 100 000 rows
(`liveSliceRows`, after k), so the bytes held are a few slices, not the window; a worker whose
finished slice is waiting stops fetching above 256 MB held. The price is more pad rows fetched
(the pad stays 1 h on each side of a slice).

The Chromium bench reads files, so it does not take this path. Node, the 1M bench IR served
by a fake Splunk source (one slice before, six after; js engine, heap sampled at every
progress event of detect, after baseline and tune):

| Stage of detect | Heap before (01db58d + O-EXP + O2) | after |
|---|---|---|
| fetch (all text held) | 623 MB | 975 MB (records parsed as slices arrive) |
| parse (text and records) | **1 219 MB** | 975 MB |
| whole detect | 1 396 MB (JOIN) | 1 239 MB (REDUCE) |

The fetch-and-parse peak falls by the window's text (244 MB here, more with wider rows or
k > 1). The smallest old space that fits the whole run is unchanged within the 32 MB steps
(1 143 MB before, 1 125-1 143 MB after): at 1M, after O2, the peak is in JOIN and REDUCE, not
in the fetch. The memory model still charges the whole fetched text (`MEM.textByte`), which is
now conservative; it is recalibrated with the other Tier 2 fixes.

### Floods: the emerging fold (O5) and the running top-K (O6')

A flood of near-identical novel sessions from many addresses is the worst case for two passes:

* **Emerging links (O5).** The emerging pass range-searched the residual sessions against each
  other and held every link (`rangeMany`, about 81 B per pair, O(n^2) within
  `emerging_residual_max`). Now `SparseStore.rangeEach` streams the pairs and each is folded into
  the degree count and the union-find at once. Unions go toward the smaller root, so each
  component's root is its smallest member and the groups do not depend on the order.
* **Report cap (O6').** Every flagged session is still built in flagged order (building annotates
  the campaigns' anomaly lists with every flagged member), but over `report_max_anomalies` only a
  running top-K on `[-risk, start, entity, flagged index]` is kept, cut back when it reaches
  2K + 1 024. The key is a total order, so the kept anomalies are those of sorting them all.

The flood fixture is `bench/flood_ir.mjs`: the demo IR plus 3 000 addresses of 10.64.0.0/10 that
send the same six novel requests (3 486 flagged sessions, one emerging group of 3 000).

| Case | Before (a149c1a) | After |
|---|---|---|
| Node, smallest old space, report cap 20 000 | 938 MB (fails at 912) | **310 MB** (fails at 284) |
| Node, smallest old space, report cap 100 | 947 MB (fails at 919) | **310 MB** (fails at 284) |
| Node, heap at the end of the pattern pass | 1 012 MB | 342 MB |
| Chromium, peak worker heap (js rung, Export JSON) | 702 MB | **292 MB** |
| Chromium, peak renderer RSS | 1 105 MB | 776 MB |

The reports are the same (flood `bbb75d00`, cap 100 `69448a74`, cap 500 `4eb68c22`, cap 0
`6992bfeb`; demo with cap 7 `7f97b9fa`, before and after). T-MEM now also runs the flood (cap 100,
so the top-K is cut back several times) at a 384 MB ceiling with the golden sha. At 1M and 1.5M
records (no flood) nothing changes: peak worker heap 907 / 983 MB and 1 344 / 1 357 MB, run to
run.

### Steps 5 to 8 together (Chromium, js rung, one Analyse after baseline and tune, then Export JSON)

| Records | Peak worker heap at 01db58d | after O-EXP, O1, O2, O4, O5, O6' | Peak renderer RSS at 01db58d | after |
|---|---|---|---|---|
| 1 000 000 | 1 934 MB | 983 MB | 2 922 MB | 2 104 MB |
| 1 500 000 | 2 653 MB | 1 357 MB | 3 833 MB | 2 766 MB |
| 1 500 000, canonical export | renderer crashed | 1 898 MB (after O-EXP alone) | crashed | 2 693 MB |

The memory model was recalibrated after these fixes (`MEM` version 2, above).

### When a window does not fit: the run store, split, sample and without detail (O8, S6)

The memory dialog (Data view) offers more than shortening the window:

* **Run store (O8).** Once an Analyse's window is accepted, the runs released to keep one (two after it) are no
  longer dropped: each is written, gzip-compressed, to the origin-private file system
  (`src/engine/runspill.js`, one folder per tab, folders older than 24 h removed at boot) when
  at least 256 MB is free, and read back when it is opened, its exports unchanged (a tagged
  line encoding keeps the Maps, typed arrays, NaN and shared references a JSON round trip would
  lose; tested on the demo: views and the canonical, JSON and JSONL exports of a reloaded run
  are the same). This keeps runs openable; it does not lower the peak or the retained heap
  (1M, three Analyses, `--gc`: retained 42, 318, 570, 571 MB, as before). Reading a run back
  releases another first, so the runs in memory stay at the same number. The Runs table marks
  them "stored" (or "released" when nothing could be written; such a run stays in memory until
  the Analyse succeeds). The "memory" storage rung has no run store: a copy there would stay in
  the worker's heap, so nothing would be freed.
* **Split.** "Split into N consecutive runs" (`splitWindows`): consecutive whole-hour windows of
  at most 90% of what fits, run one after another with learn off (so every part sees the same
  baseline), each kept in the run store, or downloaded when this browser has no storage. Sessions
  that cross a boundary are cut in two; each part is the CLI's `--live-window a,b` run.
* **Sample (opt-in).** "Sample whole time blocks" (`allow: "sample"`; never chosen for the user):
  whole blocks of the window within 90% of what fits, chosen as a baseline's blocks are. The
  report carries `sampling: {live: {blocks, budget_rows}}` and every view shows a "Sampled"
  banner. The Python CLI gives the same report byte for byte with
  `ir run --live-window "a1,b1;a2,b2" --live-budget-rows N` over the same slices
  (`tests/test_js_parity.py::test_sampled_live_identical`, two block layouts). Without
  `allow: "sample"` a sampled live plan is refused, so default reports never change.
* **Without detail (S6).** "Analyse without per-session detail" (`detail: false`; the CLI's new
  `ir run --no-detail`, parity-tested) is offered when the window fits without the kept results
  but not with them (`memEstimate().detailOff`).

### View caps and the import check (S6)

The views no longer draw everything. The archetype map and the session timeline draw at most
50 000 points and the graph at most 20 000 nodes (`VIEW_CAPS` in `src/ui/model/report.js`):
every anomaly first, then the sessions with the smallest FNV-1a of their id, so the sample is
the same each time. Each view says "n of N shown". A paged table keeps its 64 most recently
used pages. Exports, counts and the report are unchanged (the demo's 1 266 sessions are under
every cap). A report file dropped on the Data view is checked before it is read: the gzip
trailer gives the text size, and above 400 MB of JSON, or above a fifth of the budget (the parse
takes about 5x the text), it is refused with the CLI as the way to open it.

### The reaction to failures (December 2026)

`MEM` version 3 (`DESIGN.md` 30, review R14) adds `MEM.react` = 4 400 B: one open session's
reaction state (`xmetrics` `RAcc`: two failure pools with a 10-bin histogram and 32 samples, the
32-entry shape table, the 8-entry route and follow rings), allocated on the session's first
failure and released when the session finishes. Measured in Node over 20 000 states with every
ring full: 4 218 B each (heap plus array buffers; the typed-array headers are most of it). The
batch sessionizer keeps one open session per REDUCE partition, so `estimate` charges
`P x MEM.react` in `parts.fixed` (P = `Config.partitions`, 64 by default: about 275 KB), not per
session; a finished session keeps only two packed words on the live-session columns and
`xm.react` in its aggregate. `liveRow`, `session` and `sessionNoDetail` were not re-measured with
`bench/pipeline_bench.cjs` in this change; the T-MEM ceilings (224 MB, flood 384 MB) still hold.

### Traffic features, payload structure and ARTEX marks (0.1.7, January 2027)

`MEM` version 4 (`DESIGN.md` 31.11) adds the 0.1.7 per-session state. The open-session parts
are lazy and, like `MEM.react`, charged `P` times in `parts.fixed`: `MEM.traffic` = 2 200 B
(`TAcc`: the 64-slot UA table, the 64-entry window ring, four header sets, eight repeated names)
and `MEM.marks` = 6 000 B (`MAcc`: at most 64 IDs, 16 name classes, 8 loot names). The site-wide
distinct-UA sketch `MEM.siteKmv` = 204 800 B (128 x 4 B x at most 400 buckets) is charged once in
`fixed`. `MEM.ipTraffic` = 96 B per session (worst case: every address has traffic state) joins
the time-lapse fold in `iptl`, and `MEM.session` grows by 8 B for the packed S word and the
compact `results[].traffic` columns. These constants come from the design sizes; they were not
re-measured with `bench/pipeline_bench.cjs` in 0.1.7, and the T-MEM goldens
(`test/fixtures/mem_ceiling.json`) were regenerated.

### The per-IP time lapse and graph filtering (December 2026)

The time lapse (`report.ips.rows[].timeline`, `IPS_VERSION` 4, `DESIGN.md` 23.14) adds one term
to the memory model: `MEM.ipTlKey` = 144 B a session, times `MEM.ipTlShare` = 1 (every session
charged). The Threat IPs fold keeps the status / WAF split by start bucket in `IpAcc.tl`, one
packed `Int32Array` per address (11 ints a key: the key and its 10 values), made on the second key
with room for 2 keys and doubled when full; a single-bucket address stores nothing. Measured in
Node over 100 000 addresses (heap plus array buffers, with and without the buffer), every session
in its own bucket: 2 sessions an address cost 270 B (135 B a session, the worst case: the typed
array and its `ArrayBuffer` headers are most of it), 3 cost 119 B a session, 5 cost 107 B, 20 cost
79 B, 100 cost 58 B. The first version kept keys and values in two buffers starting at 4 keys and
charged 48 B x 0.5 = 24 B a session: 6-11x under what it used (278 B a session at 2 sessions an
address). It is held until the end of detect and is part of the detect peak in `estimate()` (term
`iptl`), so the preflight and the watchdog count it. At most 400 keys an address.

There is deliberately **no live column**: the lives (`MEM.liveRow`, about 2 600 B) are kept for
every session for the whole detect, so a per-session time lapse column would have cost every
session 70-150 B whether or not its address is kept. Everything else per bucket comes from the
live columns that already exist, only for kept addresses, in dense arrays of at most 400 buckets
freed after each row. The worst case is about +135 B a session (charged 144 B), under 0.5 % of a
session's live rows (`MEM.rowsPerSession` = 30 rows of `MEM.liveRow`).

The report side is capped too: at most **40 000 stored points** (sparse bucket rows and thin
triples) over all rows, about 2.4 MB of JSON and about 6 MB of retained arrays in the page at
worst. Rows past the cap (in build order, so deterministic) carry `timeline_omitted` and the page
says "n of N addresses" and falls back to a lower bound from sessions. The page model's answer for
one address is bounded at 400 buckets, 2 000 sessions, 200 markers and 64 resource lanes (under
about 200 KB). The demo report stores 2 886 points for its 618 rows (every row has one).

Graph filtering adds no graph rebuild and no relayout: hiding or dimming sets sigma node and edge
states. Its extra memory is typed per-node attributes (about 40 B a node) and a CSR index (about
8 B a link direction), at most 20 000 nodes (`VIEW_CAPS.graphNodes`; the input and the model clamp
`maxNodes` to 100..20 000). "All sessions" copies references to the filtered rows only.

### Bounded inputs (O9, O10, O12, O13)

* **O9.** A targeted run on dropped files passes the File handles to the engine, which streams
  them (`Blob.stream()`) instead of copying their bytes through the page first. The baseline
  and live file paths already streamed. PCA for the archetype map stays in the render worker;
  with the 50 000-point cap its input is small.
* **O10.** The search-job fallback pages 20 000 rows with two pages in flight (was 50 000 with
  three): about 20 MB of page text held instead of about 80 MB.
* **O12.** A row longer than 16 MiB (an unterminated quote makes the rest of a stream one row)
  fails the slice with `RowTooLong` and its byte offset, in the splitter and in `IrReader`,
  instead of growing until the tab dies.
* **O13.** The census, skew and k-probe searches read at most 16 MB.

Not done, and why:

* **O7 (compact per-session detail).** Packing `results` into typed arrays would lower the
  `session` constant, but every view, export and the Python-parity digest read those objects;
  with the run store and "without detail" the gain does not justify the risk now.
* **O11 (a columnar ReportModel index with a cached sort).** The views are within their time
  targets at 1M; the caps above bound what they draw.
* **Partitioned spill (Tier 3).** Splitting one Analyse into partitions that spill their
  aggregates to OPFS mid-run would lift the live limit itself. It is deferred to 0.1.3; split
  and the CLI cover larger windows until then.

### The memory work, before and after (Chromium, js rung, one Analyse after baseline and tune)

Base 7342317 (before any of it) against this round:

| Case | Worker heap before | after | Renderer RSS before | after |
|---|---|---|---|---|
| 300 000, no export | 450 MB | 430 MB | 868 MB | 856 MB |
| 1 000 000, no export | 1 309 MB | 964 MB | 1 943 MB | 1 619 MB |
| 1 500 000, no export | 2 018 MB | 1 275 MB | 2 784 MB | 2 335 MB |
| 2 000 000, no export | renderer crashed | 1 683 MB | crashed | 3 133 MB |
| 1 000 000, Export JSON | 1 934 MB | 1 070-1 143 MB | 2 922 MB | 2 119-2 192 MB |
| 1 500 000, Export JSON | 2 653 MB | 1 420 MB | 3 833 MB | 2 657 MB |
| 1 000 000, three Analyses, `--gc` | 1 716 MB | 1 707 MB | 2 772 MB | 2 954 MB |

The three-Analyse peak is the third Analyse with two runs held (by design: keep one, two after
it); after S5 and O3 alone it measured 1 625 MB, so the run-to-run spread of this case is about
100 MB. The retained heap after it fell from 822 to 571 MB (S5, O3). Reports and digests are the
same throughout (1M JSON `a927bddd`, 1.5M JSON `3dfa7a73`).

## Sizing guidance

These are for one browser tab, at about 30 requests per session. Scale the session figures by
your estate's own ratio.

Measured after the memory work (Chromium, js rung; the whole run is baseline, tune and one
Analyse of about the same size; `MEM` version 2). Rows are live IR rows (web plus extras, after
k), which is what the Data view's estimate counts:

| Live window | Sessions (at ~30 rows/session) | Analyst machine | Expect |
|---|---|---|---|
| up to 200 000 rows | ~6 000 | any, 4 GB and up | ~16 s for the whole run, ~430 MB worker heap, ~0.9 GB renderer |
| up to 550 000 rows | ~17 000 | 8 GB | ~45 s, ~1 GB worker heap, ~1.6 GB renderer (~2.2 GB with an export) |
| up to 750 000 rows | ~25 000 | 8 GB, few other tabs; 16 GB comfortable | ~61 s, ~1.3 GB worker heap, ~2.3 GB renderer (~2.7 GB with an export) |
| over 750 000 rows | | | refused before the fetch (see "Memory guard"): shorten the window, analyse one IP, split it into consecutive runs, sample whole blocks, or use the Python CLI. 1.05M rows complete after "run anyway" (79 s, 1.7 GB worker heap, 3.1 GB renderer: 16 GB and nothing else open) |

A 4 GB machine's budget (1.4 GiB) fits about 800 000 rows by the model; it warns above about
560 000. The budget, not the machine, is what the guard checks; Settings can raise it.

Each figure assumes a baseline of about the same size is loaded. A larger baseline costs
little in detect, because its store is typed arrays. It does cost time in buildBaseline, and
memory while the baseline is being built.

* **Rung.** Any rung handles the sizes above. Rungs differ by a few seconds, not by
  capacity. `auto` picks the fastest CPU rung on machines without a real GPU. Use `main` only
  when workers are blocked, because it freezes the page for seconds at a time (see below).
* **Baseline row budget.** The default budget is now **1 000 000 rows**. The old default was
  20 000 000. `src/ingest/plan.js` and the Data view use the new default. A 20M-row baseline
  cannot be held in a browser tab: it is about 13x the measured ceiling. The budget is still
  adjustable. Raise it only with fewer, simpler fields.
* **Store on disk.** A 1M-row store is 695 MB in OPFS. Browsers allow a site a share of free
  disk; Chrome allows up to about 60%. Check `navigator.storage.estimate()` on locked-down
  machines.

## Vector store, search and reload (`browser_bench.cjs`)

The batch search test uses 200 000 rows × 48 non-zeros, 2 000 queries, k = 5. The links test
uses 20 000 near-identical sessions.

| Rung | P | searchMany | Queries/s | Links 20 000 |
|---|---|---|---|---|
| gpu (SwiftShader) | 3 | 37 518 ms | 53 | 3 805 ms |
| wasm | 3 | 1 314 ms | 1 522 | 209 ms |
| js | 3 | 1 697 ms | 1 178 | 210 ms |
| single | 0 | 3 332 ms | 600 | 203 ms |

Every rung returned identical hits and links.

Start-up:

* cold: 1 496 ms init, of which the benchmark is 1 200 ms and the SwiftShader warm-up is
  535 ms;
* with a cached decision: 283 ms init, 439 ms wall.

Interactive neighbour query at 1M rows:

* p50: 20.7 ms;
* p99: 27.7 ms;
* max: 296 ms.

The target was p50 ≤ 5 ms, so this target is still missed. The reason is the same as before:
the synthetic store's Zipf columns have very long posting lists. The single-query path is not
yet used by the UI. There is no "query by example" view.

Reload of a 1M-row store (695 MB):

| Storage | Save (serialise) | Write | Load | First query | Searchable |
|---|---|---|---|---|---|
| opfs-sync | 1 202 ms | 2 560 ms | 1 773 ms | 70 ms | **1.84 s** |
| opfs | 1 233 ms | 2 633 ms | 1 540 ms | 74 ms | **1.62 s** |
| idb | 1 228 ms | 2 614 ms | 2 558 ms | 37 ms | **2.60 s** |

OPFS reloads about 1 s faster than IndexedDB. All three meet the 3 s target.

## UI responsiveness (`ui_bench.cjs`, 1 000 000 records, after)

The page runs the full demo flow (baseline, tune, detect) in the engine worker. A scripted
analyst then walks the tabs.

| What | Measured |
|---|---|
| Boot to first rendered report | 41.5 s (the whole pipeline) |
| Tab switches | 36-127 ms to content |
| Click to next paint (Event Timing, the INP input) | ≤ 16 ms for every click except the graph |
| Anomalies table: 10 382 rows, 40 scroll steps | 1.5 s in total, about 40 rows in the DOM (virtualised), no long frames |
| Sort a column | 224 ms |
| Open a session | 51 ms |
| Archetype map (PCA of 16 801 sessions in the render worker) | 332 ms |
| Graph tab | 7.5 s to drawn (layout in the render worker), plus one 270 ms Long Animation Frame (219 ms blocking) when sigma first draws |
| Page JS heap | 33 MB |

Apart from the graph's first draw, no Long Animation Frames were recorded. On the worker rungs
during the pipeline:

* page long tasks: 0;
* worst heartbeat lateness: 9 ms.

The `main` rung runs the engine on the page thread. Before this round, its longest task was
9.0 s. The engine now yields between pieces of input and between join shards, which brings the
longest task down to 3.3 s. The heartbeat timer can still be late by about 9 s, because
`scheduler.yield()` continuations run before timers. `main` is a fallback, not a mode to
choose.

**UMAP** is not in the app. The archetype map uses PCA. In Node, `umap-js` on dense
2 048-dimensional vectors took:

* 7.3 s for 2 000 sessions;
* 17.6 s for 6 000 sessions.

PCA took 69 ms for 6 005 sessions. At the session counts above, UMAP would take minutes. That
is too slow to add without sampling.

## What was changed, and why

Each change keeps the output identical. Tests in `test/stream.test.mjs` check the new code
against the old reference functions.

1. **Fast-property objects.**
   * Change: `webRequest` (parser), `wafHit` and `sessionAgg` are now built with one object
     literal or `Object.fromEntries`, in the same key order as before.
   * Why: they used to be built with a loop of keyed stores on `{}`. With 50 fields, V8 turned
     these objects into dictionaries, so every later read in MAP and REDUCE was a hash lookup.
   * Result: in this one change, `replace()` on 1M rows went from 5.2 s to 0.08 s. Aggregate
     time fell by about 4x.
2. **Streaming ingest.**
   * Change: the engine now reads uploaded files as a stream: `Blob.stream()`, then
     `DecompressionStream` for gzip, then `TextDecoderStream`. Each piece goes straight into
     the record reader and the plan's MAP stage (`RecordReader`, `PlanBuilder`).
   * Before: the engine decompressed and decoded each file to one string, split it, then
     mapped it.
   * Results:
     * The whole text of a window is no longer held next to its records. This is most of the
       saving in renderer RSS, and the reason 1.5M records now fits.
     * The data quality checks are counted in the same pass.
     * Progress now reports MB and rows during ingest.
3. **Yielding.**
   * Change: the JOIN/REDUCE stage (`PlanBuilder.finishAsync`) and ingest yield to the event
     loop every 16 ms.
   * Result: cancel requests and progress get through. On the `main` rung, the page can paint.
4. **Smaller hot-path fixes.**
   * **Plan cache:** plan lookup uses a trie of Maps instead of a joined string key.
   * **Missing values:** the check is skipped for long values.
   * **Context key:** cached by array identity.
   * **CRC32:** has an ASCII fast path.
   * **SHA-1:** reuses its buffers.
   * **`str.strip()` emulation:** returns early when there is nothing to strip.
   * **`setdefault`:** uses plain stores.
5. **Links on the CPU rungs.**
   * Change: each query row is scored and folded straight into the union-find. The full
     candidate list is no longer built first.
   * Result: on the captured 1M live window (10 159 rows, 35.5M candidate pairs), links went
     from 3.55 s to 2.09 s.
6. **Links on the GPU rung.**
   * Change: candidate pairs from the GPU are now:
     * packed into `Uint32Array` buffers (`PairBuf`);
     * counting-sorted by query;
     * re-scored exactly into growing typed arrays.
   * Before: they were kept as arrays of small objects.
   * Result: peak heap went from 3.3 GB to 1.6 GB, and clusters time fell by a third.
7. **Default baseline budget.** The default went from 20M rows to 1M rows (see "Sizing").

## What a real GPU would change

SwiftShader runs WebGPU on the CPU. Under SwiftShader, the GPU rung is about 25-30x slower
than wasm for batch search, so `auto` never picks it here. That is correct for this machine.
On a real GPU, these are expectations only; none of them were measured:

* **Batch search over a large store** (hundreds of thousands of rows, thousands of queries) is
  the one stage likely to gain. The scoring is a wide, regular sparse dot product.
* **Links on a near-duplicate flood** gain little. They are bound by:
  * reading candidate pairs back from the GPU (35M pairs at 1M records);
  * the exact CPU re-score and fold that keeps results identical across rungs.
* **Ingest, MAP, JOIN, REDUCE and fingerprinting** gain nothing. They run in the engine worker
  on every rung, and they are about 80% of the run.
* **Memory** does not change, apart from GPU buffers. The 4 GB renderer limit still applies.

So expect a real GPU to shorten detect by a few seconds at 1M records, not to change sizing.
The start-up benchmark decides per machine, and the decision is cached.

## Not done, and known misses

* **Interactive query p50 at 1M rows:** 20.7 ms against a 5 ms target.
* **MAP is single-threaded.** It runs in the engine worker and is not spread over the pool.
  Read+MAP is now the largest stage (7.6-8.3 s at 1M). Spreading it would need the MAP output
  sharded per worker and merged.
* **Partitioned spill (Tier 3), deferred to 0.1.3.** The aggregates of one Analyse stay in the
  JS heap, which is what sets the live limit (750 000 rows). Finished runs are spilled to OPFS
  (the run store, "Memory guard"), and a large window can be split into consecutive runs, but
  one Analyse does not spill its partitions mid-run.
* **`main` rung:** the page still stalls for seconds.
* **Graph:** the first draw has a 270 ms frame.
* **UMAP:** not shipped; PCA is used instead.
* **Not measured:** WebGPU on real hardware; Firefox and Safari; the 4 and 8 GB machine figures
  in "Sizing", which are the model's, from the budget rule.

## Kernels (Node, `bench/kernel_bench.mjs`, 100 000 rows, 200 queries, ms per query)

| Non-zeros per row | JS inverted | WASM inverted | WASM rows (f64x2) | Mismatches |
|---|---|---|---|---|
| 12 | 0.182 | 0.101 | 0.838 | 0 |
| 48 | 0.862 | 0.597 | 2.139 | 0 |
| 120 | 2.396 | 1.256 | 11.092 | 0 |

The inverted kernels win at every density. The rows kernel is kept for dense query blocks and
as a cross-check. JS and WASM results are bitwise equal.

## Targeted runs: one IP against the whole window (docker e2e, `page_e2e.cjs`)

Splunk Web over HTTPS in the `wp-https` container, Chromium with WebGPU on SwiftShader, the
same machine as above. The baseline (2026-12-04 to 2026-12-14) is built and tuned once per rung;
then the Data view's **Analyse one IP** runs `203.0.113.150` (the ARTEX attacker) over the live
day 2026-12-14, and the Analyse card runs the whole live day. Times are wall clock from the button
press until the job panel closes: the Splunk searches (census and slices), the transfer, parsing
and detection. Three passes on two rungs (2026-12-18):

| Rung | Pass | Rows fetched, targeted | Rows fetched, whole day | Targeted s | Whole day s | Speed-up |
|---|---|---|---|---|---|---|
| gpu | 1 | 3 253 | 56 185 | 1.2 | 15.5 | 13x |
| gpu | 2 | 3 253 | 56 185 | 1.3 | 13.8 | 11x |
| gpu | 3 | 3 253 | 56 185 | 1.1 | 14.0 | 13x |
| js | 1 | 3 253 | 56 185 | 1.2 | 16.0 | 13x |
| js | 2 | 3 253 | 56 185 | 1.8 | 18.7 | 10x |
| js | 3 | 3 253 | 56 185 | 1.1 | 13.7 | 12x |

* The targeted web search returns 5.8% of the day's rows (2 slices; the extra sources are
  fetched unfiltered and are included in both counts). The targeted report (1 session, 801
  requests, 1 anomaly, campaign K0016 FULL CHAIN) equals Python's `ir run --target-ip
  203.0.113.150 --live-window 1797206400,1797292800` on the rows of `ir fetch --target-ip`, byte
  for byte, on both rungs; the whole-day report stays identical to Python's after the targeted
  run (a targeted run never changes the state).
* The speed-up grows with the window, because the targeted cost is dominated by fixed costs
  (search dispatch, the extra sources) while the whole-window cost scales with its rows. The
  Python engine on the same IR (DESIGN.md 24.5) shows the detection part alone: 0.29 s on the
  targeted rows against 5.82 s on the whole day (20x).

## Threat IPs (`report.ips`) and Azure resource ids: overhead in the browser

Before = HEAD `fe12d79` (built from a detached worktree, IR 1 input), after = this change (IR 2
input: whole lower-cased resource ids), same machine, `bench/pipeline_bench.cjs --rung js`, run
alternately (before, after, before, after), 2026-12-18. Stage times are wall clock from the
engine's progress events; detect includes building `report.ips`.

| Data | Build | Pass | buildBaseline | detect | export canonical | whole run | peak worker heap | report bytes |
|---|---|---|---|---|---|---|---|---|
| demo (docs/demo, 1 266 sessions, 462 anomalies) | before | 1 | 5.31 s | 2.10 s | 0.47 s | 8.13 s | 341 MB | 13 734 972 |
| | before | 2 | 5.41 s | 2.40 s | 0.39 s | 8.46 s | 335 MB | |
| | after | 1 | 5.09 s | 2.22 s | 0.46 s | 7.98 s | 292 MB | 14 577 095 |
| | after | 2 | 5.87 s | 2.92 s | 0.41 s | 9.40 s | 283 MB | |
| 1M records (`webprint synth --scale`, 16 801 live sessions, 10 382 anomalies) | before | 1 | 18.9 s | 25.7 s | 4.86 s | 50.2 s | 1 612 MB | 167 467 466 |
| | before | 2 | 17.8 s | 25.1 s | 4.91 s | 48.5 s | 2 367 MB | |
| | after | 1 | 18.6 s | 24.5 s | 4.78 s | 48.5 s | 1 630 MB | 168 830 955 |
| | after | 2 | 18.6 s | 24.0 s | 5.33 s | 48.6 s | 1 711 MB | |

* **Time:** within run-to-run noise at both sizes (detect at 1M: 25.1-25.7 s before, 24.0-24.5 s
  after; the demo's detect spread, 2.1-2.9 s, is larger than any difference). The Python engine's
  own measurement of the same work (DESIGN.md 25.4) is 1.35 s of 75 s detect at 1M (1.8%), which
  this browser run cannot resolve.
* **Report:** `ips` adds 0.84 MB to the demo report (926 KB block: 618 rows of 1 099 IPs) and
  1.36 MB (+0.8%) at 1M. The after reports' canonical digests equal the Python engine's (demo:
  `9d1603a6...`).
* **Memory:** peak worker heap is unchanged within the sampler's spread (one before pass peaked
  at 2 367 MB during a GC-late sample). These inputs have at most a few thousand distinct
  addresses; see the next section for inputs with many.
* **Docker e2e** (`page_e2e.cjs`, the live day, 56 185 rows, Splunk over HTTPS): full Analyse
  15.8 s / 16.6 s (gpu, two runs) and 15.6 s / 15.3 s (js) against 14.0 s and 13.7 s in the
  earlier run of step 6 (RESULTS.md). The Build step, which does no Threat IPs work beyond the
  per-request counters, slowed by the same order in these runs (17.3 -> 18.3-20.4 s), so the
  difference is mostly the container and machine state of the day; the 1M bench above, run back
  to back, shows no measurable overhead.

### High-cardinality input (many distinct client addresses)

The browser fold keeps one partial per distinct client address until `build()`, so its memory
grows with the number of addresses, not with the row cap (500 + anomalous). The runs above have
at most a few thousand addresses; botnets, DDoS traffic or CGNAT ranges can have far more.
`bench/ips_memory.mjs` (node 22, `--expose-gc`, one minimal session per address, 2026-12-18)
measures the retained heap per address:

| | before (review) | after |
|---|---|---|
| regular address (`IpAcc`) | about 2 725 B | 1 865-1 869 B |
| thin-only address (`thinAdd` tally) | about 349 B | 329-333 B |
| 1 000 000 regular + 1 000 000 thin-only addresses | | 2 391 MB before `build()`, 2 953 MB after it (15.6 s) |
| 200 000 + 200 000 | | 482 MB before `build()`, 598 MB after it (2.8 s) |

What changed: the name sets of a partial (ok hosts, Front Door hosts, APIs, App Service sites,
origins) keep the 16 smallest names, as Python's `_add_small` always did (they were unbounded);
the maps most addresses never fill (attacks, resources, ASNs, countries) and the name sets start
as one shared empty object; a thin tally keeps its hours and days in exact-size arrays; and
`build()` no longer keeps a derived object and a bucket array for every address (the compare
sides are summed in the population pass and the kept rows derive their numbers again). The
fold is still O(addresses): at about 2.2 KB per address (regular plus thin), a worker with a
4 GB heap holds roughly 1.5 million distinct addresses. Larger inputs need the Python engine,
which spills the per-address partials to disk (DESIGN.md 25.4).

**With asset engagement (`report.assets`, the default since DESIGN.md 27)** the limit is lower:
each regular address also keeps its asset cells (about 570 B per cell, two cells for a typical
Front Door + backend address) and each thin-only address a small resource tally (+70 B); see
"Asset engagement" below. At about 3.35 KB per address (regular plus thin), a 4 GB worker holds
**roughly 1 million** distinct addresses. Setting `assets_enabled = false` (Settings) drops the
cells and restores the 1.5 million figure (the thin tally is kept either way: 2.2 KB).

## Asset engagement (`report.assets`): memory in the browser fold

`bench/assets_memory.mjs` (node 22, `--expose-gc`, 2026-12-18) feeds N regular addresses, one
ip: session each with two resource ids (Front Door and APIM), three edges with `edge_rm`, a WAF
rule on a quarter of them, to an `IpFold` with and without cells (`assets_enabled`), and N
thin-only addresses with and without the `T_RID` tally, then runs `build()` with the assets
block. Retained heap:

| | 200 000 + 200 000 | 1 000 000 + 1 000 000 |
|---|---|---|
| regular address, cells off / on | 1 803 / 2 938 B | 1 799 / 2 934 B |
| per cell (2 per address) | 567 B | 567 B |
| thin-only address, without / with `T_RID` | 349 / 421 B | 345 / 417 B |
| heap before / after `build()` | 714 / 904 MB | 3 548 / 4 428 MB |
| `build()` (ips + assets) | 3.7 s | 23.1 s |
| `report.assets` | 57 KB, 3 rows, 128 columns, 384 cells | 57 KB |

The design gate (DESIGN.md 27 / design section 9) was 300 B per cell; the fold is **above it at
567 B**, so the high-cardinality limit above is lowered and `assets_enabled = false` is the
documented way back to the old limit. The first version measured 936 B per cell and 597 B per
thin address; what brought it down without changing a byte of output: the cell's KMV, host list
and bucket counts are exact-size arrays (`splice` left 16+ slots of slack in each; the buckets
were a `Map`), the per-address counter entry (`SPECIAL`) is made only when a count is non-zero,
and the thin `T_RID` tally is a flat `[key, requests, blocked, ...]` array instead of a `Map`
of pairs. What is left is the 25-slot cell itself (about 250 B with its two boxed timestamps),
the per-address `Map` of cells, and the small arrays; getting under 300 B would need a packed
numeric store per address. Python keeps about 1.2 KB per cell in a partition (spilled to disk).

**Docker e2e** (2026-12-19, `run_e2e.sh` RUNGS=gpu,js, the live day, 56 185 rows): full Analyse
22.3 s (gpu) and 21.9 s (js), targeted 203.0.113.150 1.7 / 1.8 s; the 2026-12-18 CISA run on the
same estate took 19.0 / 19.1 s and 1.5 / 1.5 s. Baseline builds took 29.3 / 28.9 s against
24.6 / 25.0 s with no engine change in the baseline path beyond the REDUCE hooks, so part of the
difference is the shared machine (the Python bench in `docs/PERFORMANCE.md` 13 shows no stage
slower than noise); the upper bound for the assets cost in the browser is about +15% of Analyse.
The canonical report grows by 59 KB (`report.assets`, +0.4%).

## CISA ARTEX indicators (table `c261455@fceb8a6c854a`): overhead

The indicator table (454 indicators) is matched once per record, before redaction, where the
record is read: in the SPL projection (`webprint_cisa_web` / `webprint_cisa_extras`) for Splunk
input, in `webprint.cisa` for files read by Python. The browser engine only reads the IR slot
f29 (indicator ids), so its cost is the aggregation and the `report.cisa` block. Measured
2026-12-18 on the docker estate (synth seed 7) and the demo data. The design estimate was
+15-25% on the IR search.

**SPL search time** (Splunk 10.6.2.5 in docker, HTTPS, one search at a time, alternating with
and without the CISA macro; `_nocisa` macros are the same projection with f29 empty, generated
by `python -m webprint.ir macros`):

| search | window | with CISA (s) | without (s) | overhead |
|---|---|---|---|---|
| `ir_web` | live day, 54 453 lines | 15.01, 14.65, 14.66 | 11.33, 10.67, 11.10 | +3.7 s (+33%) |
| `ir_web` | 10-day baseline, 102 323 lines | 31.34 | 21.40 | +9.9 s (+46%), one run |
| `ir_extras` | live day, 1 461 lines | 0.66, 0.62, 0.63 | 0.42, 0.56, 0.44 | +0.2 s |

The expanded `ir_web` search is 172 424 characters with the CISA macros and 25 004 without.
Output grows by 13 865 bytes on the live day (30 026 845 against 30 012 980; only the 301 hit
rows and the `~end` tag carry text). The overhead is above the estimate: about a third on a web
day. Not measured: the design's 2-4 KB header variant and whether `if()` short-circuits the
untaken branches. Operators who do not want the indicators can clear `cisa_rules` in Settings;
the app then runs the `_nocisa` searches.

**Python file path** (`webprint.cisa` in the parser, seed 7, 167 466 records): about
17.5-20.1 us per record off against 33.5-33.8 us on (+14-16 us, 1.7x on the parse stage only).

**Browser engine** (`tools/parity_dump.mjs` on `docs/demo/data`, node 22, three alternating
runs; the IR already carries f29, so this is the engine's own work):

| | ms (3 runs) | report bytes | report sha256 |
|---|---|---|---|
| CISA on (default) | 8 126, 8 578, 8 813 | 14 781 586 (`report.cisa` 5.9 KB) | `94d7c00b...` (= Python) |
| `--set cisa_rules=[]` | 8 211, 8 378, 8 349 | 14 771 279 | `c9aa2c7e...` |

Within run-to-run noise (medians 8.58 s against 8.35 s).

**Docker page run** (`page_e2e.cjs`, RUNGS=gpu,js, live day): Analyse 19.0 s (gpu) and 19.1 s
(js), canonical report = Python's on both; the earlier Threat IPs runs took 15.3-16.6 s. The
difference is the `ir_web` search above (+about 4 s), which Analyse waits for.

**Extra fixture** (`cisa_fixture.py`, 59 records against the estate baseline): `ir run` 16.1-17.3
s (Python), `parity_dump.mjs` 6.0-6.6 s (JS), byte-identical reports.

## Splunk context: ES searches and the context build (docker e2e, `ctx_e2e.py`)

Measured on the docker stand-in (`splunk/docker/webprint_es_stub/`, one search head, live day
of the seed-7 estate: 14 567 window addresses, 661 scope addresses) by `ctx_e2e.mjs` and
`ctx_e2e.py check` (2026-12-19).

| Step | Measure |
|---|---|
| ip_intel pre-pass, variant C (`CIDR(ip)`), 202 943 KV rows (200 157 bare) | 49-54 % of the IR web search of the same day (several runs) |
| the same at the P7 cap, 250 000 bare rows | 10.72-11.52 s against 19.38-20.74 s for the IR web search (54-58 %, three runs; gate 60 %) |
| the same with 1 000 159 bare rows, before the cap was lowered | 28.55 s against 26.36 s (108 %), and 28.97 s against 23.13 s (125 %) in the last run: over the gate, hence `CTX_TI_UNION_MAX = 250000` |
| 1 001 000 bare rows with the cap | P7 counts 250 001, variant C is refused (`too_large`) and the exact variant A2 runs instead |
| the noncanonical probe | 2.1-2.3 s against 1.6-1.8 s for one full ip_intel read (gate: at most 2 x the full read or 3 s) |
| notable post-pass with the macro prefix (`get_notable_index` = `index=notable` or `search index=notable`) | scanCount 157 against 61 540 for the unprefixed macro search, the same 143 rows |
| whole fetch in Node as admin (probes, pre-pass, the fed `runIr` analysis of the live day, scope, post-pass over notables, risk and threat matches) | 34.9 s |

**Context build** (`context.build` in Node, median of 7, the e2e input: 661 scope addresses,
14 165 guard rows, 2 788 ip_intel ranges, 152 exact hits):

| Input | Before | After |
|---|---|---|
| e2e input (394 notable rows, 183 risk rows) | 1 082 ms | 193 ms |
| the same with 20 000 notable and 20 000 risk rows | 1 525 ms | 581 ms |

The guard tested every window address against every range (14 165 x 2 788, each parsing the
address into a BigInt) three times per build (once directly and once in each `threat_list`).
It now parses each address once and finds an IPv4 range's matches by binary search over the
sorted guard rows (the same list in the same order; the context vectors and the e2e parity are
unchanged). The design's budget (50 ms for 2 500 x 20 000 hits) is **not** met: the rest is
address parsing in `tiParse`/`scope` and string sanitising (`clean`) of every row. Build runs
once per run, after the analysis, in the engine worker.

## The Splunk job path: quotas, time-outs and faults (0.1.8 stage A, mock Splunk)

`splunk/ui/tools/bl_scale.mjs` runs a baseline build against the mock Splunk
(`splunk/ui/test/mock/`) in a child process: a week of the demo's live rows, Splunk's role
quotas, jobs that scan 30 000 events/s, an export that goes silent until done (as a slow search
does behind a proxy), and with `--faults` the faults of a bad day: 3 % of dispatches answered
408 (half after the job was made), 2 % of pages answered 408, 2 % of pages cut mid-body, 0.5 %
stalled for 30 s, 2 jobs lost after 60 % of their pages, and a 60 s 429 storm (Retry-After: 2)
20 s in. `--check` compares the kept rows (those whose record time is in their slice's window)
with the mock's own count. "Before" is the 0.1.7 tree (`--src`), "after" this tree. Node 22, one
machine, the mock and the client on the same cores.

| Case | Build | Time | Rows fetched (re-sent) | Splunk disk, peak | Client RSS, peak | Jobs left | Kept = expected |
|---|---|---|---|---|---|---|---|
| 10M, admin | 0.1.7 | 295 s | 12.38M (19.3 %) | 1 274 MB | 1 338 MB | 0 | (9 999 805) |
| 10M, admin | 0.1.8 | 114 s | 10.00M (0 %) | 181 MB | 303 MB | 0 | yes |
| 10M, user (100 MB, 3 searches), faults | 0.1.7 | failed after 31 s: the first 429 (HTTP 429 - ERROR: Search not executed) | - | - | 56 MB | 0 | - |
| 10M, user, faults | 0.1.8 | 350 s | 10.10M (0.99 %, the 2 lost jobs) | 71 MB | 438 MB | 0 | yes |
| 50M (5M events, k = 10), admin | 0.1.7 | 1 248 s | 50.76M (1.5 %) | 8 244 MB | 8 844 MB | 0 | (49 998 981) |
| 50M, admin, faults | 0.1.8 | 747 s | 50.10M (0.2 %, the 2 lost jobs) | 222 MB | 591 MB | 0 | yes |

* **Plan.** 0.1.7 cuts the week into 14-18 slices of about 700 000 rows (3.6M at k = 10), two at
  a time, with a pad of 3600 s on each side of every slice; the export is cut by the idle
  proxy, and it falls back to jobs of up to 3.6M rows. 0.1.8 reads the role quota and sizes the
  slices: 111 848 rows for admin (the 64 MiB hold), 69 905 for a 100 MB user (80 % of the disk
  over C = 2), 4 jobs at a time for admin; the pad is fetched once per block (no re-sent rows).
* **408 and 429.** 0.1.7 gives up on the first 429 of a user's job quota. 0.1.8 retries every
  408 and reset in place (dispatch by its own sid: a lost reply finds the job, never a second
  one; a page resumes at its first undelivered row), and the 60 s storm costs 6 refused
  requests (one shared cool-down that grows over every worker, one probe per cool-down) where a
  per-request Retry-After of 2 s would have cost about 60. The retry budget (60) bounds retries
  without progress: each completed slice gives one back, so 81 retries over 528 slices pass, and a
  storm or a Splunk that keeps dropping the searches still fails cleanly.
* **Memory.** The client holds one slice of text at a time per job: the 50M build peaks at 591 MB
  RSS (0.1.7: 8.8 GB, pages of 3.6M-row jobs) and 222 MB of the user's Splunk disk (0.1.7: 8.2
  GB, over any role's quota but admin's).
* **Leak found on the way.** `sleep()` (rest.js) and `Semaphore.acquire` (context.js) left an
  abort listener on the build's signal per call; 0.1.7's 50M build reached 2 100 of them (Node
  warns at 1 500). They now remove it (test: `jobs.test.mjs`, "sleep and Semaphore waits").

Exactness with faults (`splunk/ui/tools/bl_parity.mjs`, 800 000 events, faults on: resets, 408s,
idle stalls, 2 lost jobs, a max_count of 60 000 so that 9 jobs are truncated and split, a 429
storm): the canonical report of the baseline built through the job path, tuned and run on the
same live IR, has the same sha256 as through today's export path and as from the IR file of the
padded window: `6c42001a...dc46f` all three (165 sessions, 77 anomalies; the job path fetched
800 007 rows, the export path 812 093). The docker counterpart is step 5e of `splunk/docker/run_e2e.sh`
(`splunk/docker/RESULTS.md`).

## The guarded baseline budget and stratified sampling (0.1.8 stage B, mock Splunk)

A baseline window is planned within the memory budget before anything is fetched. The census
(hourly, plus a 900 s census and an extras census and probe when the window must be sampled)
gives the window's rows; a default Row budget over a window that fits is exact (R1); over one
that does not, the budget rises just enough for the minimum fraction (2 % by default, Settings
1-100 %) up to the Row budget maximum (90 % of the rows the baseline model fits, in steps of
100 000), and the window is cut into UTC time tiles (12 h down to 15 min), picked round-robin
over the 14 weekday x half-day strata. A plan that cannot meet the minimum is refused before any
search runs, with the newest whole days that would build. With the sample, the web slices carry
the SPL window clause (only the records of the block leave Splunk). The watchdog stops a
baseline at 1.00 of the budget; a k far above the probe's (the first done job) re-plans once.

`splunk/ui/tools/bl_scale.mjs --build` (Node 22, the engine in-process) and
`splunk/ui/tools/bl_chromium.cjs` (Chromium, the engine worker, js rung; worker heap from CDP)
against the mock Splunk: 5M events x k = 10 = 50M records over a week, 2 GB default budget.

| Case | Plan | Time | Rows sent (MB) | Peak | Jobs left |
|---|---|---|---|---|---|
| 0.1.7, 50M, Chromium (P4 research) | the whole week, 1M budget not applied to k | - | - | renderer crash (out of memory) | - |
| stage A, 50M, Node, fetch only | the whole week | 747 s | 50.10M | 591 MB RSS (fetch, no build) | 0 |
| 50M, admin, Node | raised budget 1 111 112, 15 min tiles, 14/14 strata, 2.20 % | 56 s | 1.27M (656) | heap 1.58 GB (no GC pressure at 4 GB) | 0 |
| 50M, admin, Chromium | as above | 47 s | 1.27M (656) | **worker heap 926 MB** | 0 |
| 50M, probe says k = 1, Chromium | re-planned at k = 10 after the first done job (4 jobs deleted before paging), then as above | 49 s | 1.27M (656) | worker heap 796 MB | 0 |
| 50M, user (100 MB, 3 searches), faults, Node | as above, C = 2, 181 slices of 69 905 | 134 s | 1.37M (708; 100 000 re-sent, the 2 lost jobs) | Splunk disk 66 MB | 0 |
| 50M, minimum 5 % | refused before any job: "... 2.7 % ... A window of the newest 4 days can be built." | 0 s | 0 | - | 0 |
| 500k events, probe k = 1, Node | re-planned to k = 10: 2 h tiles, 19.9 % | 42 s | 1.01M | - | 0 |

* **408 and 429** (user quota, faults): 6 dispatches refused 429, 6 dispatch 408, 4 page 408, 1
  reset, 2 jobs lost: 13 retries, the build completes with the same plan and no job left.
* **The mock's clause** keeps the events of `[a, b + 120 s]` of each block (its record skew), so
  it sends about 15 % more rows than the plan's 1.10M; the real clause (docker step J6a, Splunk
  10.6) keeps exactly the block's records: 20 581 rows sent for a 19 540-row plan, against
  33 131 without the clause (1 h pad), with the same kept records.
* **The model** (MEM version 5, `estimateBaseline`): 1.40 GB at 1.11M rows; the measured worker
  heap is 0.93 GB, so the model stays above. The Row budget maximum at 2 GB is 1 400 000.
* The Chromium number is above the 0.7 GB first estimated for a 1M sample: the raised budget
  is 1.11M rows (2 % of 50M over the 90 % fill), and the mock sends 1.27M; the design's
  expectation for this case was 0.85-0.95 GB.

### Through the UI (0.1.8 stage D, `test/browser/baseline_budget.spec.cjs`)

The same mock, driven through the Data view (Plan, Build, Analyse, Analyse one IP, the exports,
Settings), as a plain user (100 MB of search disk, 3 searches), with the job panel's Details open
and its text checked for addresses at every tick:

| Case | Plan shown | Build | Job panel | Jobs left |
|---|---|---|---|---|
| 500k events x k = 10 (5M records), memory budget 0.6 GB | Row budget 300 000 (the maximum), 22 blocks of 30 min, 5.9 %, 14/14 periods | 13 s, "sampled 5.9 %" | 47 slices, the ETA shown on 61 ticks, no address | 0 |
| `BIG=1`: 5M events x k = 10 (50M records), 2 GB | raised to 1 111 112 (at most 1 400 000), 18 blocks of 15 min, 2.2 %, 14/14 periods | 45 s, "sampled 2.2 %" | 181 slices, the ETA shown on 235 ticks, no address | 0 |

Stage E moved the ETA to the front of the rate line below the fetch line: at the panel's
360 px the full "Slice i of n · rows of about N rows · MB · about T left" was cut before the
ETA (the spec now reads the ETA there; the counts line's title keeps the whole line). Re-run
after the change: 500k x k = 10 at 0.6 GB, 47 slices, the ETA on 66-71 ticks, no address.

`bl_chromium.cjs` on the stage D tree (admin, 50M records, 2 GB): 2.20 % sample, 1.10M planned
records, build 42 s, peak worker heap **924 MB**, renderer 2.56 GB, no address in the progress
events or the page's storage, no job left. With a minimum of 90 % the Plan shows the refusal
card and a Build is refused before any IR search.

## Baseline in slices (0.1.9)

A summary of the four sections that follow (stages A-D) and of the UI runs (stages E and F). A
Splunk baseline is built in 6 h UTC cells: records live in typed arrays between MAP and REDUCE
(compact records), each cell is joined and sessionized on its own with a carry of what may
still change, the cells are kept in OPFS, and the finalize merges them into the one-shot's
state. The state digest and the reports equal the one-shot's in every case of PARITY.md.

**Memory model.** MEM version 6 (`engine/memmodel.js`): `liveRow` 615 B, `mapRow` 490 B,
`reduceSession` 11.5 KB, `finSession` 7.2 KB, and the sliced terms (`estimateSliced`,
`rowsThatFitSliced`: the open cell's fetch, MAP and JOIN, the carry, the memory store when OPFS is
missing, and the finalize's partitions). The planner's exact threshold for a sliced build is
min(6 000 000, 90 % of `rowsThatFitSliced`) (D7); above it the window is sampled to min(that,
3 000 000) records by default (D6), with the badge and the 2 % minimum. At the 2 GB default budget
that is the 6M cap (0.1.8: about 1.4M exact).

**Measured** (Chromium, the shipped bundle, js rung, OPFS sync handles, the mock splunkd with
unique references, a 7-day window of 28 cells; details in "Stored cells, resume and reuse"):

| Rows in the window | Plan | Build | Peak worker heap | Stored in OPFS | The same window again |
|---|---|---|---|---|---|
| 1 000 000 | exact | 110 s | 305 MB | 117 MB | 15.8 s, 28 of 28 cells reused |
| 3 000 000 | exact | 281 s | 786 MB | 313 MB | |
| 5 000 000 | exact | 457 s | 1 072 MB | 510 MB | |
| 6 000 000 (cap) | exact | 553 s | 1 337 MB | 607 MB | |
| 50 000 000 | sampled 5.99 % (3M rows) | 302 s | 966 MB | 329 MB | 9.6 s, 15 of 15 cells reused |

So the build is exact up to about 5M records within about 1 GB of worker heap, and up to the 6M
cap within 1.4 GB. The stored cells take about 100 bytes a row (gzip level 1). The sliced build
takes about 1.75 x the one-shot's time in Node at 1M (118 s against 68 s; the encode, gzip and
sha256 of the cells and the per-cell sessionizer) and about half its peak (620 MB against
1 494 MB); the Python twin takes 1.4 x its one-shot (294 s against 210 s at 1M).

**Resume and reuse** (rows or searches fetched again):

| Case | Where | Fetched |
|---|---|---|
| Node, 1M rows, stopped after 10 of 28 cells, resumed | `tools/bl_sliced.mjs` | 648 690 rows: the 18 unfinished cells (a build never stopped fetches 1 005 520; the resume's share of it is about 590 000, the rest is the open cell and the pad overlap) |
| Chromium UI, a 12-cell build killed by a reload after 6 cells, resumed | `test/browser/sliced.spec.cjs` | 12 IR searches against 24 for a full build of the same window; the state digest equal to the full build's |
| Chromium UI, a finished build loaded from the stored slices | `sliced.spec.cjs` | 0 IR searches (the census only) |
| the same window again | Node, Chromium, docker 5g-5 | 0 rows; 7.5 s against 44 s on docker Splunk |
| the window moved by one day (3 days, 12 cells, aligned to 00:00 UTC) | `test/cache.test.mjs` | 5 cells (7 of the 8 shared cells from the store), 19 searches against 29 |
| 3 late events in one hour of day 2 | `cache.test.mjs`, docker 5g-3 | that cell and the cells after it whose carry changed (docker: 2 of 28 fetched, 26 reused) |
| Screenshot run (`test/browser/shots_v019.cjs`): "default" over 2 days (8 cells), then over 3 days | mock Splunk | the second plan: 8 stored, 4 fetched (about 21 900 of 65 600 rows) |

**Not measured.** A real estate's join references close within the join TTL, so its carry
should be far smaller than the mock's unique-reference week (up to 240 000 carried records at
6M); the 50M and 6M Chromium runs were run once each. The docker Splunk checks (RESULTS.md step
5g) run the engine in Node against the real search API; the Chromium runs use the mock.

## Compact records and the streamed head slice (0.1.9 stage A)

**What changed.** Between MAP and REDUCE the records no longer live as JS objects
(`engine/compact.js`). A `RecStore` keeps each record as tagged u32 words in paged typed
arrays: a presence mask over the 62 WebRequest fields, then only the values that differ from
the defaults (strings interned in a 64-shard `StrTab`, or kept by reference in a chunked array
when a field is mostly distinct; numbers as u32 or f64 words). The shuffle (`CShuffle`) keeps
columns per destination (p: group, entity, ts, id, rank, seq, kind, display, target, peers,
primary, record handle; t/b: key, ts, id, seq, rank, record handle). `take` sorts an index in
the order the comparator defines (strings compared as strings, never by intern id: review R11)
and rebuilds one tuple at a time, so a join group or a REDUCE partition is the only part decoded.
Tuples of any other shape (patches) are kept whole. The join records have their own store,
dropped after the b-join; the whole shuffle is dropped after REDUCE, before cross. The slice
at the head of the plan order streams into MAP (below). `globalThis.WP_COMPACT = 0` restores the
0.1.8 object shuffle (the tests compare both).

**Outputs.** Unchanged. `test/compact.test.mjs` runs the demo (baseline, live detect and
baseline), the AGW fixture and a 200k-record mock week through both shuffles and checks that
every `take` yields the same tuples, with the same key order in every record, and the same
canonical state and report; with tiny pages, chunks and 2 shards (every boundary crossed); with
the strings interned in reverse order; and with a head slice undone mid-way. `docs/demo/data`
regenerates byte-identical; the r1m digest (Node, below) is the same before and after.

**Bytes a record** (Node, the typed arrays only, `CShuffle.bytes()`): 183-193 B at the end of
MAP, 330-346 B at the JOIN peak (the join store and the p columns together), 198-201 B when
REDUCE starts (bench 300k to 2M, r1m).

### Chromium (bench/pipeline_bench.cjs, js rung, `--no-export --no-gpu`, baseline then tune then one detect)

Peak worker heap (CDP, used JS heap; the typed arrays are outside it: add about 0.33 KB a
record at JOIN, 0.2 KB at REDUCE):

| Records | Build before | after | Build JOIN / REDUCE before | after | Detect before | after | Build time before / after |
|---|---|---|---|---|---|---|---|
| bench 300k | 284 MB | 141 MB | 190 / 238 | 107 / 117 | 406 MB | 305 MB | 9.3 / 9.3 s |
| bench 1M | 648 MB | 425 MB | 577 / 648 | 230 / 343 | 1 221 MB | 684 MB | 31.1 / 27.5 s |
| bench 2M | 1 561 MB | 713 MB | 1 129 / 1 406 | 480 / 580 | 1 587 MB | 1 073 MB | 54.6 / 52.4 s |
| bench 1M, non-ASCII (UA, URL) | 714 MB | 412 MB | 501 / 643 | 225 / 347 | 1 044 MB | 599 MB | 29.7 / 29.9 s |
| r1m (881k baseline records) | 1 386 MB | 647 MB | 940 / 1 243 | 409 / 647 | 1 773 MB | 869 MB | 59.4 / 47.4 s |
| r3m (3.0M) | 3 125 MB | 1 984 MB | 2 803 / 3 125 | 1 411 / 1 984 | 1 099 MB | 2 518 MB * | 166.8 / 158.1 s |
| r5m (5.0M) | renderer crash in JOIN at 3.8 GB | 2 626 MB | 3 797 / - | 2 385 / 2 570 | - | 2 795 MB * | - / 279.2 s |

Non-ASCII: every "Mozilla", "Windows" and "/api/" of the four bench 1M files rewritten with an
accented letter (two-byte strings in V8).

The fetch-and-MAP (ingest) peak falls with the compact MAP output: 405 → 167 MB at bench 1M,
663 → 264 MB at r1m, 2 061 → 767 MB at r3m (1 171 MB at r5m). The bench reads files, so the
streamed head slice (below) plays no part here.

\* At r3m and r5m the detect numbers after are the build's garbage, not live data: with the
build's peak lower, V8 ran no major collection between the build and detect (the used heap
rises from 1 753 MB at the end of the build, monotonically, through detect; at r5m it falls to
696 MB at the first collection, in neighbours). Before, the collection came at detect's JOIN
(2 985 → 549 MB). The Node runs below force collections and show the live heap.

### Node (tools/meas.mjs, the engine in-process, `--expose-gc`, baseline build with extras)

`heapUsed + arrayBuffers` (the typed arrays included). "Live" forces a full collection at the
progress events (at most every 300 ms) and keeps the largest value after it; "sampled" is every
50 ms with V8's own collections (at a 6-7 GB heap limit V8 collects late, so it is mostly
garbage).

| Records | Live peak before | after | Sampled peak before | after | Build time (sampled) before / after |
|---|---|---|---|---|---|
| r1m (881k) | 1 185 MB (JOIN) | 834 MB (REDUCE) | 2 362 MB | 1 434 MB | 59.4 / 69.3 s |
| r3m (3.0M) | 3 943 MB (JOIN) | 2 586 MB (REDUCE) | 5 619 MB | 3 826 MB | 235.1 / 220.5 s |
| r5m (5.0M) | - | - | out of memory at the 7 GB heap limit (300 s) | 6 338 MB | - / 410.8 s |

In Node the build is up to 15 % slower at 1M (the records are encoded once and decoded at each
take; JOIN is about 2x the object shuffle's time); in Chromium it is as fast or faster (less
collection work). The demo's build (102k records): MAP 1.4-2.0 s → 1.8 s, JOIN 0.6 → 1.2 s,
REDUCE 1.2-1.5 → 1.2-1.3 s.

r1m with detect, not forced: state `14fa9c92...c870a` and report `5738fb5a...2066b` before and
after (31 055 baseline sessions, 5 314 live).

### The streamed head slice (0.1.8 R14, amended)

0.1.8 held every chunk of a slice until the slice and all earlier ones were done. Now the
earliest slice not yet handed on (the head) is parsed chunk by chunk as it arrives. Before its
first streamed chunk a checkpoint of MAP is taken (the shuffle's list lengths, the mapper's
sequence, the counters, the IR diagnostics); if the slice is retried, re-queued, split or its
job expires, MAP is restored to it, so the slice's records are parsed once and in order. Rows
refetched on a resume are those of 0.1.8 (the slice that failed is fetched again from its
start; nothing else): the 800k fault run (`bl_parity.mjs`, resets, 408s, lost jobs, splits)
fetches 800 007 rows (0.1.8: 800 007; the mock re-sent 62 609-71 708 of them, its faults are
random) and its canonical report is still `6c42001a...dc46f`. The same run (Node, heap sampled
every 50 ms and at every progress event, the baseline build only):

| Path | Chunks streamed / held | Head slice undone | Most text held | Peak heap before | after |
|---|---|---|---|---|---|
| job path, faults | 102 / 17 | 1 (a lost job) | 41 MB | 1 361 MB (warned `mem_high`) | 799 MB |
| export path | 49 / 60 | 0 | 66 MB | 1 577 MB | 774 MB |

Tests: `stream_collect.test.mjs` (undo on retry and on split; fewer chunks held),
`jobs.test.mjs` (the lost-job case with streaming).

### MEM version 6

`liveRow` 1 200 → 615 B and `mapRow` 600 → 490 B (the largest per-row share measured with the
typed arrays counted, x 1.15: review R22), plus `reduceSession` 11.5 KB (a baseline session's
aggregate before the state: 10.1 KB measured at 3M, x 1.15; the model missed it before because
the JOIN term, now smaller, covered it). Derivations, per run, heap = CDP peak of the stage +
typed bytes of the stage:

* `liveRow`: the detect peak less the model's other terms (fixed, baseline, pool, report, time
  lapse), per live row: bench 300k 452 B, bench 1M 533 B, bench 2M 415 B. 533 x 1.15 = 615.
  The R22 floor of 930 B applied "until calibrated"; this is the calibration.
* `mapRow`: the build's fetch-and-MAP peak (CDP heap + 192 B a record of typed arrays) less
  fixed, per record: bench 1M 338 B, bench 2M 381 B, r1m 391 B, r3m 425 B, r5m 419 B (the bench
  reads files, so no fetched text is held). 425 x 1.15 = 490.
* `reduceSession`: the build's REDUCE peak at 3M (1 984 MB + 0.2 KB x 3.0M = 2 572 MB) less fixed
  and 535 B a row (the measured `liveRow`), per baseline session: 10.1 KB; x 1.15 = 11.5 KB.
* detect's fetched text (`parts.fetch`) is bounded as the baseline's held text: at most
  `holdBytes` plus a slice per other worker (`concurrency`, default 2). v5 charged the whole
  window's text, conservative since O4; with the smaller v6 rows that term tied with JOIN, and
  "Analyse without detail" (offered only when it lowers the estimate below the block) would no
  longer have appeared.
* `finSession` 6 200 → 7 200 (the P2 number x 1.15). The one-shot stages after REDUCE hold the
  whole AggRun and peak at 16-18 KB a session in Chromium (r3m: 1 753 MB at 97k sessions); the
  sliced finalize does not, and stage C calibrates it there.

The model against the runs (`estimate`, `estimateBaseline`, MB):

| Run | Model | Measured (heap + typed) | Ratio |
|---|---|---|---|
| detect bench 300k | 339 | 305 | 1.11 |
| detect bench 1M | 732 | 684 | 1.07 |
| detect bench 2M | 1 274 | 1 073 | 1.19 |
| build bench 1M | 621 | 441 | 1.41 |
| build r1m | 954 | 819 | 1.17 |
| build bench 2M | 1 027 | 809 | 1.27 |
| build r3m | 2 927 | 2 572 | 1.14 |

Detect at r1m (172k live rows, 31k baseline sessions): the model says 374 MB; Chromium shows
869 MB, the build's garbage again (no major collection in detect); Node, with collections
forced, 433 MB live, and Node's heap runs about 1.25 x Chromium's (bench 1M detect: 853 MB live
in Node, 684 MB in Chromium; Node has no pointer compression), so about 350 MB.

So at the 2 GB default budget `rowsThatFit` (live, 16k baseline sessions, 3 workers) is 1.76M
(v5: 1.16M), `rowsThatFitBaseline` 2.05M (v5: 1.59M), the Row budget maximum 1.8M (v5: 1.4M) and
`rowsThatFitSliced` 8.5M (not used by the planner yet: stage B). Plans over the old limits now
fetch whole windows where they sampled; outputs of a window that fitted before do not change.

## The sliced baseline build (0.1.9 stage B)

**What changed.** A Splunk baseline is built in 6 h UTC cells (`engine/sliced.js`; DESIGN.md
"Sliced baseline build"). The plan is cut on the grid (`ingest/plan.js` `cellPlan`), its slices
come in cell order, and `BaselineSink` routes each slice's records to its cell's
`CellBuilder`: MAP, JOIN (T by key with a carry of the groups that may still meet a record; the
B sweep per key with its open facts, pending requests and unswept records carried) and REDUCE up
to a cut B, below which nothing can change. What is final is kept as an encoded partial (the
order-preserving `treecodec`), what may change is the carry (its sha256 is its signature). The
finalize tail merges the partials partition by partition in the one-shot's order. Stage B keeps
the partials in memory (`MemStore`); OPFS, resume across page loads and reuse are stage C. A
cell's records may come in any order (seq orders only duplicates), so a re-fetched cell gives
the same partial.

**The join-span guard.** A join reference closed in one cell that recurs later throws
`JoinSpanError`; the build restarts from the cell that closed it with the key kept open (6 h
longer), re-fetching only those cells' slices. Beyond 3 restarts or 64 keys, or when an open key
would hold the cut B back more than two cells or keep more than 100 000 records (R6), the
one-shot builds the same plan. On the demo, the agw demo, the synth variants and a mock week with
unique references, nothing restarts. The mock's template rows, which repeat their references all
week, restart 3 times and fall back: 47 140 rows fetched instead of 9 428 (5 times, a one-day
window of 4 cells).

**Measurements** (Node 22, 4 vCPU; `--expose-gc`, heapUsed + arrayBuffers after a full
collection at each cell end and every 20 000 records, the IR texts held in both; scratch script
over the same per-cell texts):

| Input | One-shot peak | Sliced peak | One-shot time | Sliced time |
|---|---|---|---|---|
| demo baseline with extras (103k records, 40 cells) | 213 MB | 77 MB | 5.9 s | 7.9 s |
| synth 4 days, `--vary-days --long-sessions --boundary-joins --gap-days 2` (51k records, 17 cells) | 81 MB | 44 MB | 2.8 s | 5.5 s * |
| mock splunkd, 2 days with unique references (62.5k records, 8 cells), through the engine | - | - | 6.2 s | 10.3 s |

\* with the collections of the measurement. The encoded partials of the demo take 30 MB
(`storeBytes`), the largest carry 1 698 records and 464 KB. The peak of a sliced build is one
cell's MAP and JOIN plus the carry plus the partials (in memory in stage B; OPFS in stage C);
the one-shot's is the whole window's. The time is the one-shot's plus about a third on the demo
(the encode and decode of the partials and the per-cell sessionizer); the finalize runs once.
`tools/sliced_dump.mjs` prints the cells, their partial and carry sizes and the digests of both
builds for any IR files.

## Stored cells, resume and reuse (0.1.9 stage C)

**What changed.** The cells of a sliced build are written to OPFS where the storage rung has it
(`engine/partials.js`; DESIGN.md "Stored cells, resume and reuse"): per cell a `.wpp` (the
partial: meta, the closed and carried group hashes, the slice sentinels, then one block per
partition and one per partition's head tuples) and a `.wpk` (the carry out), each block gzip
level 1 (fflate, sync: the finalize reads one partition of one cell at a time) with its own
sha256, then the manifest. The finalize merges from the files (a sync access handle per file in
the worker), so the heap holds one partition of every cell, not the partials. The slice
sentinels (end tags, the cisa slice counters) are kept per cell and fed at the flush, so a cell
is a pure function of its key, its census and its carry in. A build is a job; a stopped or
killed build resumes from its stored plan and cells; the same window again, or the next day's,
reuses the cells whose key, census and carry in match. Without OPFS the cells stay in memory for
the build (the memory store, D3: the model's `memStore` term). The Row budget maximum of a sliced
build is min(6 000 000, 90 % of the sliced model's rows); the default sample target of a sampled
window is min(that, 3 000 000) (D6, D7).

**Chromium** (`tools/bl_chromium.cjs`, the shipped bundle `--base ./dist/`, js rung, OPFS sync
handles, the mock splunkd with unique references, 7 days, k = 10, the default budget; the peak
worker heap from CDP `Runtime.getHeapUsage` every 250 ms, the renderer RSS of the run's
processes; 4 vCPU; one run each):

| Rows in the window | Plan | Build | Peak worker heap | Renderer RSS | Stored | Again (reuse) |
|---|---|---|---|---|---|---|
| 1 000 000 | exact, 28 cells | 110 s | 305 MB | 1.1 GB | 117 MB | 15.8 s, 28 of 28 cells, the same state digest |
| 3 000 000 | exact, 28 cells | 281 s | 786 MB | 2.2 GB | 313 MB | |
| 5 000 000 | exact, 28 cells | 457 s | 1 072 MB | 3.4 GB | 510 MB | |
| 6 000 000 (the D7 cap) | exact, 28 cells | 553 s | 1 337 MB | 3.7 GB | 607 MB | |
| 50 000 000, default budget | sampled 5.99 % (D6: 3 000 000 rows), 15 cells of 30 min tiles | 302 s | 966 MB | 2.8 GB | 329 MB | 9.6 s, 15 of 15 cells, the same state digest |

The peak is the open cell's fetch and JOIN plus the carry (this mock's unique references keep
up to 240 000 carried records at 6M: far more than real estates, whose references close within
the join TTL) plus the finalize's partitions; it stays within 1.4 GB at the 6M cap (the design's
estimate was 1.1-1.3 GB). The stored bytes are about 100 bytes a row gzipped (the design assumed
about 50: the mock's carries are large). The renderer RSS includes the page, the pool and the
OPFS handles.

**Node** (`tools/bl_sliced.mjs`, the engine in-process against the mock, a MemoryFs in the place of
OPFS, heapUsed + arrayBuffers every 100 ms):

| 1 000 000 rows (28 cells) | Time | Peak heap | Rows fetched | State digest |
|---|---|---|---|---|
| one-shot over the same plan | 68 s | 1 494 MB | 1 005 520 | `366ae6cb7828b944` |
| sliced, the memory store (D3) | 121 s | 816 MB | 1 005 520 | the same |
| sliced, stored | 118 s | 620 MB | 1 005 520 | the same (and the Chromium run's) |
| the same window again (28 of 28 cells reused) | 13 s | 696 MB | 0 | the same |
| stopped after 10 cells, then resumed (10 reused, 18 fetched) | 39 s + 83 s | 636 MB | 414 464 + 648 690 | the same |

**Resume.** `test/cache.test.mjs` stops a build after 5 of 12 cells (Stop: an AbortError, the
job `stopped`) and resumes it: the stored cells are reused and only the rest is fetched; the
state equals the build without a store. On the 1M mock week the resume fetched 648 690 rows: the 18 cells not stored, about 58 000 rows (the cell open at the stop and the pad overlap) more than a build that was never stopped.

**Next day** (`test/cache.test.mjs`, a 3-day window of 12 cells on the mock, unique references).
The window moved by one day (aligned to 00:00 UTC): 7 of the 8 overlapping cells come from the
store (1 reused through its fresh variant, 6 rebased: their carry differs only in what the heads
need), 5 are fetched, 19 searches against 29 without a store. A window that starts 3 h into the
day: 9 rebased, 3 fetched. A late insert of 3 events into one hour of the second day: its cell's
census signature changes; the 2 cells before it are reused, it and the 9 after it are fetched
(the insert changed the carry every later cell starts from). Each state equals the build without
a store.

**Expectations changed (R27).** `test/sampled_ui.test.mjs`: a default-budget plan with cells
states its D6 target (1 500 000, at most 1 500 000) instead of the 0.1.8 raise to the minimum
(kept for `cells: false`). `test/budget.test.mjs`: the mock week of the sampled build has
unique references (otherwise the join-span fallback re-plans it within the one-shot's maximum)
and now also re-plans once for its short sessions (`sessions_replanned`, about 20 rows per
session). `test/sliced_mock.test.mjs`: the one-shot reference builds the sliced build's own plan
(the two modes have different Row budget maxima). `test/browser/baseline_budget.spec.cjs`: its mock
week's references recur, so the sliced plan falls back to one piece and is planned again within
the one-shot's maximum (`join_span_resampled`): the badge names that lower rate, and the done
line says why ("re-planned once (to build in one piece)"; before 0.1.9 the reason was always
records per event). No other expectation changed.

**Costs and limits.** A stored build pays the gzip and the sha256 of every block (on the 1M mock week the stored build takes as long as the memory store: 118 s against 121 s; the sliced build is 1.75x the one-shot, 68 s) and
reads every block back at finalize (twice: the lazy second pass over the sessions). The seq that
orders exact duplicate rows follows their arrival, so a cell with duplicates re-fetched in
another order (a distributed Splunk) has another carry out: the cells after it no longer match
and are fetched again (still exact). The TTL is enforced only while the app runs (R16): a user who never reopens the app
keeps the partials until the browser evicts the origin; Clear my data removes them at once.

## The Python sliced baseline twin (0.1.9 stage D)

`webprint/sliced.py` builds the baseline in the browser's cells (`ir run --baseline-days`,
`webprint baseline --baseline-days`); the state is the one-shot's and the browser's. Measured
on the 1M fixture (`webprint synth --scale --records 1142857 --days 8`, projected to IR: 1 006 907
baseline records over 7 days, 28 cells, 535 MB of IR; the demo config), one process each,
Python 3, workers 1, 4 vCPU, peak RSS from `getrusage`; the time is to the AggRun, then the
state (`build_baseline`):

| 1M fixture | Records read | To the AggRun | Total | Peak RSS | Stored | State digest |
|---|---|---|---|---|---|---|
| one-shot (`parallel.run_plan`, spills to disk) | 1 006 907 | 179 s | 210 s | 533 MB | | `b64b6b0203940369` |
| sliced, cells in memory (`PartialStore()`) | 1 006 907 | 252 s | 282 s | 1 382 MB | | the same |
| sliced, cells on disk (the CLI's default: its temporary directory, or `--partials`) | 1 006 907 | 267 s | 294 s | 649 MB | 237 MB | the same |
| the same window again (`--partials`, 28 of 28 cells reused) | 0 | 49 s | 75 s | 501 MB | 237 MB | the same |
| stopped after 10 cells, then resumed (10 reused, 18 built) | 344 830 + 662 077 | 69 s + 161 s | | 652 MB | 237 MB | the same |
| the browser's sliced build (Node, `tools/sliced_dump.mjs --no-oneshot`) | 1 006 907 | | 118 s | | | the same |

The partition of the IR into cell files takes 36-41 s of each sliced run (it reads and writes
every record once). The sliced build is 1.4x the one-shot (the per-cell JOIN and sessionizer,
the encode and decode of the partials); the carry peaks at 31 116 records (36 MB encoded), with
20 735 join groups carried over the run. A resume rebuilds only the cells not stored: 662 077
records re-read, the 18 cells after the stop (a stopped cell is never stored half built). The
stored cells take about 235 bytes a record (zlib level 1 of the tagged JSON, where the browser
gzips its own encoding: about 100 bytes a record). Without `--partials` the CLI keeps the cells
in its temporary directory (as the one-shot's spills), so the peak is the open cell plus the
carry plus the finalize's partitions, not every partial. The 1M parity case is
`tests/test_sliced.py::test_the_1m_fixture_sliced_equals_one_shot_and_the_browser` (marked
slow, 11 min: it generates the fixture, builds the one-shot, the sliced build and the Node build,
and deletes the fixture).

## Other checks

* **JIT probe** (16 passes over 64K):
  * 2.1-2.4 ms with the JIT;
  * 38 ms with `--js-flags=--jitless`, which emulates Edge "enhanced security". This mode shows
    the banner, disables WASM and gives the same results digest (`esm.spec`).
* **Device loss mid-run** (`ladder.spec`): the engine drops to `wasm` and gives the same
  results.
* **CSP `script-src 'self'` without `'wasm-unsafe-eval'`:** `wasmCompileAllowed = false`, so
  the JS kernels run, with the same digest.
* **Docker end-to-end** (`splunk/docker/run_e2e.sh` against the Splunk stand-in, with the new
  `.spl`):
  * 26 checks passed, 0 failed;
  * the report is byte-identical to Python on gpu, wasm, js, single, main and auto;
  * the AppInspect gate passed.
