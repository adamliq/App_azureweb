# webprint performance

All numbers in this document were measured on the machine below, using the commands shown. A target
that was not met is marked as missed, with the measured value. Numbers are not rounded up. A number
that was not measured is marked "not measured".

## 1. Machine and method

| | |
|---|---|
| CPU | Intel Xeon Processor @ 2.30GHz, 4 cores (`nproc` = 4), Linux 6.18 x86_64 VM |
| RAM | 15.7 GiB |
| Python | 3.13.18, numpy 2.5.3, orjson 3.13.0 (the `[fast]` extra) |
| Disk | local virtio disk; spills and state on the same volume |

**Dataset.** The dataset was generated with `webprint synth --scale --records 3000000 --days 3 --workers 4`, which took 9.2 s and wrote 3.3 GB:

* `baseline/` holds 2,010,316 records (2.2 GB, about 1.1 KB per record), which form 61,966 sessions.
* `live/` holds 1,050,622 records (1.2 GB), which form 31,997 sessions.

A subset of about 12% was used to check that memory stays bounded: 250,389 baseline records and 129,674 live records.

**Commands.** Each run was a separate process:

```
webprint baseline d3/baseline --state ST --config d3/config.json --workers W --progress
webprint detect   d3/live     --state ST --config d3/config.json --workers W --progress --report R.json
webprint tune     --state ST --workers 1
webprint bench    --records 400000 --workers 1,2,4 --json both --micro
```

**How stages and memory were measured.**

* Per-stage times come from the `WEBPRINT_PROGRESS` step timings.
* Peak RSS is `ru_maxrss` of the largest process: the parent, or a child when one is larger.
* Profiling used `cProfile`/`pstats` per stage, plus `tracemalloc` on the cluster and store paths.

The "before" numbers are from the code as it was before this pass, run on the same machine and data. Only the `--workers 1` runs were kept. There was no copy of the old code for multi-worker runs.

## 2. Before and after (`--workers 1`, full dataset)

The baseline was built from 2,010,316 records (61,966 sessions).

| Stage | Before s | Before rate | After s | After rate |
|---|---|---|---|---|
| map | 85.4 | 23.5k rec/s | 85.6 | 23.5k rec/s |
| join | 48.2 | 41.7k rec/s | 47.8 | 42.1k rec/s |
| reduce | 59.4 | 33.8k rec/s | 52.1 | 38.6k rec/s |
| fingerprint | 16.9 | 3.7k sess/s | 16.7 | 3.7k sess/s |
| embed | 6.9 | 9.0k sess/s | 8.2 | 7.6k sess/s |
| store | 1.5 | | 2.5 | |
| patterns | 13.6 | | 15.6 | |
| save | 1.2 | | 1.2 | |
| **total wall** | **233.5** | **8.6k rec/s** | **231.5** | **8.7k rec/s** |
| peak RSS | not recorded | | 861 MB | |

The serial baseline did not get faster. Map, join and fingerprint are unchanged within run-to-run noise. Reduce improved by about 12%.

An earlier run of the same code measured 211.8 s in total, with map 80.5, join 43.5 and reduce 49.3. So the noise between runs is about ±10% at this scale. The small rises in embed, store and patterns fall within that noise.

Detect was run on 1,050,622 records (31,997 live sessions) against the baseline above.

| Stage | Before s | Before rate | After s | After rate |
|---|---|---|---|---|
| map | 43.8 | 24.0k rec/s | 42.3 | 24.8k rec/s |
| join | 23.5 | | 23.6 | |
| reduce | 31.2 | | 24.9 | |
| fingerprint | 15.4 | 2.1k sess/s | 13.6 | 2.4k sess/s |
| neighbours | 107.1 | 299 queries/s | 13.9 | 2,302 queries/s |
| clusters | **killed (OOM)** | | 8.4 | |
| patterns | not reached | | 4.7 | |
| triage | not reached | | 2.5 | |
| **total wall** | **263.7, then killed** | | **137.8** | **7.6k rec/s** |
| peak RSS | **13,493 MB, then killed** | | **1,392 MB** | |

Before this pass, detect at this scale could not finish. The kernel killed it in `clusters` at 13.5 GB RSS: one burst of 19,491 near-identical sessions produced tens of millions of candidate links, each held as a Python tuple. The new link reduction (section 4) finishes the same step in 8.4 s.

**Parity.** On the subset, the old code could complete. There, the old and new reports are byte-identical (sha256 `063e317b5330973d…`), and so are the old and new baseline states (after decompression; only `saved_at` differs). The full-scale baseline state is identical in content to the one the old code built: every file and `state.json` match, apart from `saved_at`.

## 3. Parallel scaling (after)

| Run | Workers | Wall s | Speed-up | Records/s | Peak RSS MB |
|---|---|---|---|---|---|
| baseline | 1 | 231.5 | 1.00x | 8.7k | 861 |
| baseline | 2 | 107.5 | 2.15x | 18.7k | 689 |
| baseline | 4 | 66.1 | 3.50x | 30.4k | 685 |
| detect | 1 | 137.8 | 1.00x | 7.6k | 1,392 |
| detect | 2 | 68.7 | 2.01x | 15.3k | 1,212 |
| detect | 4 | 42.7 | 3.23x | 24.6k | 1,212 |

These are the per-stage times at 4 workers.

| Run | map | join | reduce | fingerprint | embed | store | neighbours | clusters | patterns | triage |
|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 21.4 | 9.5 | 13.2 | 3.5 | 1.3 | 1.2 | | | 14.3 (serial) | |
| detect | 12.1 | 4.9 | 5.8 | 2.9 | 0.1 | | 4.2 | 2.6 | 4.3 (serial) | 2.7 (serial) |

* The parallel stages scale at or above linear. For baseline, map + join + reduce falls from 185.5 s to 44.1 s, which is 4.2x.
* The `--workers 1` path runs in a single process with one large heap. We did not establish why it is slower per record than one worker process, but the extra cost shows up as a speed-up above linear at 2 workers.
* The serial stages put a ceiling on whole-run scaling. At 4 workers, baseline `patterns` is 22% of wall time and detect `patterns` plus `triage` is 17%.

**Determinism.**

* The detect reports at 1, 2 and 4 workers are byte-identical: sha256 `fc3a0194effdf384…`, 155,643,451 bytes. They have 31,997 sessions, 20,000 anomalies (the `report_max_anomalies` cap) and 8 clusters.
* The baseline states at 1, 2 and 4 workers are byte-identical apart from `saved_at` in `state.json`. The gzip members are now written with mtime 0, so they no longer differ between runs.

At smaller scale, `webprint bench --records 400000 --workers 1,2,4 --json both` gives the speed-ups below. Fixed serial costs (patterns 3.5 s) weigh more on this small set. The report digest is the same in all six runs: `e35afc75fcfe33e7`.

| json | Workers | Baseline rec/s | Speed-up | Peak RSS parent MB | Largest child MB |
|---|---|---|---|---|---|
| orjson | 1 | 10,201 | 1.00x | 367 | |
| orjson | 2 | 17,656 | 1.73x | 305 | 202 |
| orjson | 4 | 23,879 | 2.34x | 303 | 212 |
| std | 1 | 10,184 | 1.00x | 367 | |
| std | 2 | 14,185 | 1.39x | 304 | 209 |
| std | 4 | 20,857 | 2.04x | 304 | 198 |

## 4. What changed, and the effect of each change

Each change was measured before and after on its own, and was kept only if it helped. Every change keeps outputs bit-identical. The checks are reference implementations in `tests/test_perf.py` plus the full-report digests above.

| Change | Where | Measured effect |
|---|---|---|
| Cluster links are built with block-wise numpy masked reductions and reduced to union-find node pairs. There is a sparse path for small blocks and an optional fork pool for the blocks. A `by_peer` index replaces the O(flagged²) scan of related sessions. | `engine._links_np`, `_link_block`, `_union_pairs` | Detect clusters went from OOM at 13.5 GB to 8.4 s at 1 worker and 2.5 s at 4 workers. The tracemalloc peak stays below 400 MB for 3,000 identical sessions. |
| Scoring works one query at a time. It concatenates the posting slices and weights them with `np.repeat`, then does one `np.bincount` per query. The summation is float64 in a fixed order. | `store.Segment.score_block` | One block (135 queries by 14,465 unique vectors) went from 170 ms to 25 ms. |
| Top-k is selected on unique vectors through a cached candidate index, with a fallback to full rows above 4,096 candidates. The block top-k is vectorised. | `store._score_into`, `_uindex`, `_topk_block` | `search_many` rose from 256 to 2,237 queries/s on the 62k-row store, with the same results hash. |
| The neighbour search runs in a pool when the store is on disk and the queries span more than one block. | `engine`, `store.search_many` | Detect wall time at 4 workers went from 54.7 s to 46.4 s; at 4 workers the neighbours step takes 3.8–4.2 s, against 13.9 s at 1 worker. |
| The aggregate spill format moved from `asdict` to `to_wire`/`from_wire` tuples. These are version-checked: a schema mismatch raises `ValueError`. | `aggregate`, `parallel` | The spill round trip went from 5,664 to 8,438 aggs/s. |
| Spill runs are written as a stream (`FRAME` at a time). The intermediate merge no longer builds a list. | `parallel.write_run`, `merge_runs` | The memory of the merge pass is bounded. It is tested with a generator input. |
| Views are computed once in each map and T-JOIN task. `reduce_task` calls `Sessionizer.feed_one`, which is not a generator. | `parallel`, `sessionize` | Reduce dropped by about 12% at 1 worker. No multi-worker "before" exists to compare against. |
| The parser reads properties through a fast plan. Records that carry `category` take a fast path. Blank lines are skipped before `strip()`. | `parser` | Lower cumulative time for `parse_record` under cProfile. At the stage level the gain cannot be told apart from noise. |
| When orjson returns a float for an integer outside the int64/uint64 range, `jsonio.loads` falls back to `json`. | `jsonio._maybe_bigint` | A correctness fix: orjson widened such integers to floats. The cost is about 1.5 µs per call. orjson loads take 5.5 µs, against 11.2 µs with std json. |
| Gzipped state files are written with mtime 0. | `baseline._gz_text` | States are byte-identical across runs and worker counts. |

These were tried and dropped because they gave no gain beyond noise: an axis-0 variant of the archetype `score_dense`, and `gc.disable()` or a higher gc threshold during map and reduce.

## 5. Memory

| Run | Records | Sessions | Peak RSS |
|---|---|---|---|
| baseline, subset, 1 worker | 250,389 | 7,540 | 258 MB |
| baseline, full, 1 worker | 2,010,316 | 61,966 | 861 MB |
| baseline, full, 4 workers | 2,010,316 | 61,966 | 685 MB |
| detect, subset, 1 worker | 129,674 | 4,121 | 235 MB |
| detect, full, 1 worker | 1,050,622 | 31,997 | 1,392 MB |
| detect, full, 4 workers | 1,050,622 | 31,997 | 1,212 MB |
| detect, full, before this pass | 1,050,622 | 31,997 | killed at 13,493 MB |
| tune (5,000 queries, 61,966 rows) | | | 125 MB, 2.3 s |

Records grew 8x between the subset and the full set. Over that growth, RSS rose 3.3x for baseline and 5.9x for detect.

* Memory tracks sessions and the size of the reduce partition. It does not track records, because map and join stream through spills.
* Detect holds the live sessions, their fingerprints and the report; the full-scale report is 155 MB as JSON.

A reduce partition keeps all of its aggregates in memory. For runs with millions of sessions, raise `--partitions` so that each partition stays below a few hundred MB. `tests/test_perf.py` checks the bounded structures: the cluster tracemalloc ceiling, the streaming intermediate merge, and invalidation of the `_ucache` size key.

## 6. Micro-benchmarks

These come from `webprint bench --micro`, with orjson.

| Function | Items/s |
|---|---|
| `parse_record` (AppServiceHTTPLogs / FrontDoorAccessLog / FD WAF / GatewayLogs) | 77.7k / 71.1k / 98.7k / 51.5k |
| `parse_time` | 705k |
| `SessionAcc.add` | 1.48M |
| `fingerprint_agg` | 16.5k |
| `embed_one` | 104k |
| `score_block` queries | 33.9k |

`WEBPRINT_BENCH=1 pytest tests/test_perf.py -s -k bench` reports the throughput of the neighbour search. The last run gave 1,232 queries/s against a 60,000-row synthetic store.

Records into the consume sink (`JsonlSink.write_bodies`, bodies of 100 records) measured 33.3k rec/s with orjson and 26.5k rec/s with std json. After the second pass (section 11) the same path measures 61.5k rec/s with orjson (bodies of 200 records, best of 5). These rates do not include the Event Hub client.

## 7. Section 2.9 targets

| Target | Measured | Status |
|---|---|---|
| parse → aggregate, >= 60k rec/s per core with orjson | 10.8k rec/s at 1 worker (map + join + reduce, 2.01M records); 11.4k rec/s per worker at 4 workers | **missed** |
| MAP alone, >= 80k rec/s per core with orjson | 23.5k rec/s at 1 worker; 26.5k–27.3k rec/s in bench | **missed** |
| parse → aggregate scaling, >= 3.5x at 4 workers | 4.2x for map + join + reduce; 3.50x for the whole baseline wall | met at 4; 8 workers not measured (4 cores) |
| Fingerprint, >= 10k sessions/s per core | 16.5k/s for `fingerprint_agg` alone; 3.7k/s for the whole stage (motifs, profiles, popularity) | met for the function, **missed** for the stage |
| Embed, >= 50k sessions/s per core | 104k/s for `embed_one`; 7.6k/s for the stage (vocab, stop tokens) | met for the function, **missed** for the stage |
| Baseline, 1M sessions, <= 5 min at 8 workers | not measured (largest run was 62k sessions on 4 cores) | not measured |
| Detect, 1M vs 1M, <= 5 min at 8 workers, < 4 GB | not measured; 32k vs 62k took 42.7 s at 1.2 GB on 4 workers | not measured |
| MAP worker <= 300 MB | largest child 198–212 MB (bench) | met |
| `watch` <= 2 GB for 500k open sessions | not measured | not measured |
| `synth --scale` >= 200k rec/s per process | 3.06M records in 9.2 s with 4 processes, about 83k rec/s per process | **missed** |
| `consume` >= 20k rec/s per process | 61.5k rec/s for the sink path after section 11 (33.3k before); Event Hub receive not included | met (sink only) |
| `SessionAcc.add` with `MotifAcc` <= 1.15x | not re-measured in this pass | not measured |
| Pattern matching, archetype assignment and fit, campaign linking, `parse_extra` | not measured individually; whole patterns stage 14–16 s for 62k sessions | not measured |
| Small scale: 10-day synthetic estate, baseline + tune + detect under 40 s on one core | 19.7 s | met |

The large gap on MAP has a clear cause. `parse_record` alone runs at 50k–100k rec/s. The rest of the map task costs about 20 µs per record: reading lines, JSON loads, view extraction, redaction, and marshal spill writes. All of that is pure Python.

## 8. Sizing guidance

### Event Hubs

On the Standard tier, 1 throughput unit (TU) allows 1 MB/s or 1,000 events/s of ingress, and 2 MB/s or 4,096 events/s of egress.

Diagnostic settings batch many records into one event (`{"records":[...]}`), so the byte limit applies first. Measured AFD, WAF, APIM and App Service records average about 1.1 KB in the synthetic data. Plan for 1.5–2 KB in production, because real WAF and APIM records carry longer fields.

```
ingress TUs  = ceil(peak records/s x bytes per record / 1,000,000)
egress TUs   = ceil(peak records/s x bytes per record x consumer groups / 2,000,000)
TUs          = max(ingress, egress), with auto-inflate as headroom
partitions   = max(4, TUs, ceil(peak records/s / 20,000) x 2); partitions are fixed at creation, so size for growth
consume      = --processes up to the number of partitions; each process's sink measured 61.5k rec/s
client RAM   = about (prefetch + batch) x average event size per partition; with the defaults
               (--batch 300 --prefetch 600) and 1 MB events, at most about 0.9 GB
```

| Daily volume | Average rec/s | Peak (3x) rec/s | MB/s at peak (1.5 KB) | TUs | Partitions | `consume --processes` |
|---|---|---|---|---|---|---|
| 10M | 116 | 350 | 0.5 | 1 | 4 | 1 |
| 100M | 1,160 | 3,500 | 5.2 | 6 | 8 | 1 (2 for failover) |
| 500M | 5,800 | 17,400 | 26 | 26–27 (Premium or Dedicated is a better fit) | 32 | 2–4 |

### Batch workers

The rates per run (records/s for the whole run) come from section 3.

* `--workers` up to the core count.
* Baseline runs at about 8.7k rec/s on 1 worker and 30k rec/s on 4 workers.
* Detect runs at 7.6k rec/s on 1 worker and 24.6k rec/s on 4 workers.

| Daily records | Detect wall at 4 workers (measured rate) | Hourly detect (1/24 of the daily volume) at 4 workers |
|---|---|---|
| 10M | about 7 min | about 17 s |
| 100M | about 68 min | about 3 min |
| 500M | about 5.6 h, so shard by site or category, or use more cores | about 14 min |

* Plan about 1.2–1.4 GB of RAM for each 32k live sessions in detect, and about 700–900 MB for each 62k-session baseline.
* For more sessions per run, raise `--partitions` so that a reduce partition stays bounded.

## 9. Remaining bottlenecks

1. **MAP, pure Python per record**: about 40 µs per record across the whole task, about 25k rec/s per core. Parsing is only about half of that. The rest is line handling, views, redaction and spill encoding. The next step would be fewer dict allocations in the parser plan, or a columnar fast path for one category. The fastest option would be a compiled parser in an optional extra.
2. **T-JOIN and REDUCE serialization**: marshal frames, plus building aggregates per session. These scale with workers but cost 30–40% of the single-core time.
3. **Serial patterns and archetype stage** in baseline (14–16 s, 22% of wall time at 4 workers). Serial patterns and triage in detect (17%). These set the scaling ceiling above 4 workers.
4. **Postings for mid-frequency tokens**: scoring touches about 63k postings per query on this data. A tighter `stop_df`, or pruning tokens per segment, would cut that, but it changes results, so it was not done here.
5. **A reduce partition keeps all of its aggregates in memory.** This is bounded by `--partitions`, not adaptive. Since section 11 the merge feeding it is bounded, so the aggregates (about 1,000 per partition on the 2M-record set) are what is left.
6. **Stage-level fingerprint and embed** are far below the speed of the bare functions because of the profile and vocabulary bookkeeping around them.

## 10. Reproducing

```
pip install -e .[fast,dev]
webprint synth --scale --records 3000000 --days 3 --workers 4 --out d3
for w in 1 2 4; do webprint baseline d3/baseline --state st$w --config d3/config.json --workers $w --progress; done
for w in 1 2 4; do cp -r st1 det$w; webprint detect d3/live --state det$w --config d3/config.json --workers $w --report rep$w.json; done
cmp rep1.json rep2.json && cmp rep1.json rep4.json
webprint bench --records 400000 --workers 1,2,4 --json both --micro
WEBPRINT_BENCH=1 pytest -q tests/test_perf.py -s
```

The full dataset needs 3.3 GB of input, plus room for spills, states and reports (each report is 155 MB). Delete these files after the run.

## 11. Second pass: what the first pass missed

A second, independent profiling pass looked for complexity traps, memory that was not really bounded, IPC, exception and logging costs, report writing, state load and save, and the Event Hub settings. Every change keeps outputs identical: the detect reports below are byte-identical to the ones the code produced before this pass, and the baseline states match file for file (decompressed, apart from `saved_at`).

### 11.1 Method

Same machine as section 1. Two synthetic datasets of the same shape, one twice the size of the other, to check that memory of the streaming stages does not double:

| Set | Command | Baseline records (sessions) | Live records (sessions) |
|---|---|---|---|
| A | `synth --scale --records 1500000 --days 3` | 1,005,304 (32,090) | 548,119 (16,969) |
| B | `synth --scale --records 3000000 --days 3` | 2,010,316 (61,966) | 1,050,622 (31,997) |

"Before" is a copy of the code as it was at the start of this pass, run on the same data in the same session. Peak RSS was sampled every 50 ms from `/proc` for the parent and for each pool worker, and is reported as parent / largest worker. Per-stage peaks were read the same way, keyed by the current `WEBPRINT_PROGRESS` step. Other jobs shared the machine during this pass (load average about 2.5 when idle), so wall times carry about ±10% noise. The memory figures are stable to a few MB.

### 11.2 Results

`--workers 4`:

| Run | Before wall | Before peak RSS (parent / worker) | After wall | After peak RSS (parent / worker) |
|---|---|---|---|---|
| baseline A | 34.9 s | 444 / 397 MB | 32.6 s | 371 / 199 MB |
| baseline B | 69.2 s | 686 / 652 MB | 66.7 s | 526 / 238 MB |
| detect A | 22.2 s | 684 / 291 MB | 20.1 s | 320 / 230 MB |
| detect B | 45.1 s | 1,211 / 386 MB | 41.7 s | 573 / 328 MB |

`--workers 1` (one process):

| Run | Before | After |
|---|---|---|
| baseline A | 106.6 s, 526 MB | 107.1 s, 493 MB |
| baseline B | 217.3 s, 869 MB | 202.8 s, 723 MB |
| detect A | 74.0 s, 829 MB | 60.2 s, 476 MB |
| detect B | 153.0 s, 1,361 MB | 128.2–140.3 s (two runs), 717–744 MB |

**Doubling the input (A to B)**, largest process:

| Run | Before | After |
|---|---|---|
| baseline, largest worker (reduce) | 397 → 652 MB (1.64x) | 199 → 238 MB (1.20x) |
| baseline, join workers | 125 → 212 MB (1.70x) | 103 → 152 MB (1.48x) |
| baseline, parent | 444 → 686 MB (1.55x) | 371 → 526 MB (1.42x) |
| detect, parent | 684 → 1,211 MB (1.77x) | 320 → 573 MB (1.79x) |

* The streaming stages no longer grow with the input. The largest worker rose 20% for twice the records, against 64% before.
* What still grows is held for a reason, and scales with sessions or anomalies rather than records:
  * the baseline parent holds the store, the profiles, the archetype sample and the campaign candidates;
  * the detect parent holds the anomalies of the report. These are capped at `report_max_anomalies`, which is 20,000; set B reaches the cap, set A has 10,590.
  * the join workers still hold the runs of one shard open while they merge. That is `merge_fanin` frames at most.

### 11.3 Findings and fixes

| # | Finding | Fix | Measured effect |
|---|---|---|---|
| 1 | **A merge decoded a whole partition at once.** A merge holds one decoded frame per open run, and frames were 4,096 records. A map chunk spreads over 64 partitions, so most runs into a partition are shorter than a frame. With about 150 runs per partition, every reduce merge decoded the entire partition. The same applied to join merges, to the parent's merge of the 64 embed runs (`store` and `patterns`), and to the 64 fingerprint runs. This memory grew with the input. | `parallel.write_run`: frames of at most 256 records and, after the first frame of a run, about 64 KB of marshal (`FRAME_BYTES`; the record count follows the previous frame's size). A merge now holds at most `merge_fanin` × 64 KB of marshal. | Largest worker on B: 665 → 274 MB at the same speed (FRAME 4096 vs 256: 41.3 s vs 40.3 s for map+join+reduce). Baseline parent `store` step: 547 → 284 MB. |
| 2 | **The detect report was written as two whole copies.** `json.dumps(report, indent=1)` built a 155 MB string, and `write_text` then encoded it to a second 155 MB bytes object. | `jsonio.write_pretty`: the top two levels are written item by item, and each anomaly is one call to the C encoder, re-indented. The output is the same bytes as `json.dumps(indent=1, sort_keys=True)`, proven by a randomised test. | Detect parent on B, from the start of writing to the end: 798 → 1,244 MB before; no rise after. Writing the 155 MB report: 1.0–1.2 s against 1.4–1.9 s. |
| 3 | **A `b:` join group was collected as a list.** The key is `host|path`, so a busy route such as `/` or `/api/health` puts every App Service row and front-door fact for that route, over the whole window, in one group. `join_b_group` was already written as a time-window sweep, but `b_join_task` built `recs`, `items` and a `seqs` map of the whole group before calling it. | The group is streamed with `itertools.groupby` into the sweep. Each row's first `seq` is kept only until the row is emitted. | Join workers on B: 212 → 152 MB. Memory is now the sweep window, not the route's whole history. |
| 4 | **The spill buffer was bounded per destination only.** `spill_records` (200,000) applied to each of 64+ destinations. A join task's output grows with the input divided by `join_shards`, so in practice it buffered everything. | `Spiller` also bounds the total. Past `spill_records`, the largest buffers are written (largest first, ties by key, so the result is deterministic) until half the budget is free. Map tasks (64 MB chunks) never reach it, so their runs are unchanged. | A test checks that the total stays under the limit and that the merged result equals sorting. |
| 5 | **Campaign linking was quadratic in the number of campaigns.** `_hll_names` scans every HLL name of every campaign (about 10 per campaign, up to `campaign_max` 50,000). It was called once per member in `_absorb`, once per campaign in `refresh` (which `build_state` calls for every campaign) and in report building, and once per dropped campaign in `evict`. `evict` also rebuilt `set(drop)` once per campaign. `link` deduplicated group keys with a list (`k not in gkeys`). `_next_id` scanned all campaigns for each new one. `_hll_add` copied the 4 KB registers on every add. | `campaigns.hll_index` builds the campaign → names map in one pass. `link` keeps it current as names are added or merged, and passes it to `_absorb`, `_merge`, `refresh` and `report_dict`. `evict` makes one pass over the names. Keys go through `dict.fromkeys`, there is one next-id scan per `link`, and HLLs are updated in place. | 8,001 campaigns (16,000 candidates in two runs): `link` 70.5 → 0.94 s, refresh of all 27.5 → 0.74 s, `evict` 9.5 → 0.05 s. 2,001 campaigns: 5.0 → 0.21 s, 1.72 → 0.17 s, 0.53 → 0.01 s. State digests are identical. The synthetic estate has only 14 campaigns, so the pipeline numbers above do not show this. |
| 6 | **The baseline patterns stage read every embedded row four times.** Each read is a k-way merge that decodes every row again. | Learned prototypes, motif count-min, archetype sample and campaign candidates now share one read. Only the archetype assignment, which needs the fitted centres, reads a second time. The order of updates within each accumulator is unchanged. | `patterns` step on B at 4 workers: 13.2 s → 9.6–10.8 s. |
| 7 | **All flagged anomalies were built before truncation.** Each was a full dict, then the list was sorted by risk and cut to `report_max_anomalies`. Their fingerprints, including the token bags that no anomaly shows, were all held at once. | `heapq.nsmallest` over the anomalies as they are built. It is equal to `sorted(...)[:n]`, ties included. The fingerprint reader drops `tokens` except for `--detail`. | Report bytes are identical, including the truncated count on B. Memory is now bounded by the cap rather than by the number flagged. |
| 8 | **Live rows came back from workers as tuples of Python ints and floats.** | `_detect_part` returns packed int32/float32 bytes, the same values the parent's arrays held. | The report is identical. The pickled rows are about a tenth of the size. |
| 9 | **The consume sink built a `Path` per record.** It also formatted the hour with `strftime` and hashed a fresh `Path` in the open-file LRU and the batch map. | `JsonlSink.path_for` caches the path per (prefix, UTC hour, partition), capped at 4,096 entries. | `write_bodies` went from 35.9k to 61.5k rec/s (best of 5, 87k records in 200-record bodies). |
| 10 | **The Event Hub prefetch could hold gigabytes.** `--prefetch 3000` and `--batch 1000` count events, not records, and a diagnostic-settings event carries up to 1 MB of records. The client could buffer about 4 GB per partition receiver. | The defaults are now `--batch 300 --prefetch 600`: about 0.9 GB at most, and typically far less. One batch still holds tens of thousands of records, more than one process's sink writes in a second. For single-record events, such as an APIM `log-to-eventhub` policy, raise `--prefetch`. | This was not measured against a live Event Hub; the bound is arithmetic. |
| 11 | **State files were gzipped at level 9.** | Level 6 (`vectors.GZ_LEVEL`). Content is identical and the bytes are still deterministic (mtime 0). | Profile shards compress 3.3x faster for 0.9% more bytes. Saving the B baseline: 1.0 → 0.5 s. |
| 12 | **State load converted every value through Python.** Profiles were parsed with `json.loads` on text-mode gzip, line by line. Store row columns were read into a list and copied value by value. | Profile shards are read whole and parsed with `jsonio.loads` (orjson). Row columns are taken as `array` bytes when the dtype matches. | Loading the B state: 0.36 → 0.20 s. This grows linearly with profiles and rows, so it matters at millions. |
| 13 | **`BlockIndex` applied its cap only at the first `check()`.** Until then every WAF block was held. | It trims to the `cap` earliest blocks whenever it reaches 2 × cap. A stable sort keeps exactly the same blocks and the same truncated count; a test checks this. | Memory is bounded by 2 × cap. |
| 14 | **Every spill write tried `mkdir`.** `mkdir(exist_ok=True)` raises and catches `FileExistsError` inside. About 10,000 times per 43,000 records, it was the most frequent exception in a run. | `Spiller` makes each destination directory once. | Small: roughly 10 µs per run file. |
| 15 | **X-REDUCE collected and re-sorted extra-source events.** Each partition's events were collected, then sorted, although the merge already delivers them in `reduce_events`' own order. | They are streamed (`presorted=True`). | Memory is now one episode, not one partition. |

These were also checked and found fine:

* **Per-record exceptions in the parser.** None were raised on the synthetic estate (checked with `sys.monitoring` RAISE events).
* **Progress output.** One line every 0.5 s at most; workers report per task, not per record.
* **Config pickling per task.** 4.4 KB, 32 µs.
* **The streamed fingerprint cursor (tried and dropped).** Reading the fingerprints of flagged sessions as a stream in `lives` order raised the detect parent's RSS on A from 358 to 560 MB. Interleaving short-lived decoded frames with long-lived anomaly objects fragments the heap. Loading the wanted fingerprints per part and then building the anomalies stays lower.

### 11.4 Tests and benchmarks added

`tests/test_perf.py` now covers each of these changes against a reference:

* `test_dump_pretty_equals_json_dumps`: 300 random nested documents, both `ensure_ascii` settings, depths 0 to 3.
* `test_spill_frames_follow_record_size`
* `test_spiller_total_budget`
* `test_block_index_trims_as_it_goes`
* `test_plan_with_small_spill_budgets_equals_default`: a 30,000-record estate with every join, a 300-record spill budget, 512-byte frames and a fan-in of 8, against the defaults.

`WEBPRINT_BENCH=1 pytest -s -k bench tests/test_perf.py` also runs `test_bench_sink_and_report_writer`. The last run gave 70.5k records/s through `JsonlSink.write_bodies` on synthetic bodies. `write_pretty` took 0.32 s against 0.26 s for `json.dumps` plus `write_text` on a 30 MB document of small anomalies. On the real 155 MB report it is faster, 1.0–1.2 s against 1.4–1.9 s, and it never holds the text.

### 11.5 What remains

* **The detect parent holds the report's anomalies.** At the 20,000 cap this is about 300 MB. Streaming them to disk would need `analyse_all` and the campaign summaries to work in two passes.
* **FirstUse keeps every popularity key.** Its `max_keys` argument is documented as an approximation but is not enforced. A scan that requests hundreds of thousands of distinct routes (the agentic pattern this tool hunts) grows it in proportion. Bounding it changes baseline results once a run passes 1M keys, so it was left as is.
* **The reduce partition's aggregates.** These are bounded by `--partitions`. See section 9, item 5.

## 12. Cost of the December 2026 review fixes

The correctness fixes touch hot paths: fallback ids hash more fields and the query digest, `redact_record` stores that digest, WAF match values are reduced to a shape or an exemplar, `payload_kinds` decodes until stable, and good-bot, probe and X-Forwarded-For checks were added. Measured on the same 4-core machine, before and after, `webprint bench --records 200000 --workers 1 --json orjson --micro`:

| Measure | Before | After |
|---|---|---|
| baseline rec/s (1 worker) | 8,441 | 9,199 |
| detect s | 13.38 | 13.67 |
| map stage, baseline / detect | 26.1k / 26.7k rec/s | 26.2k / 27.0k rec/s |
| `parse_record[appservicehttplogs]` | 92.9k/s | 82.0k/s |
| `parse_record[frontdooraccesslog]` | 74.9k/s | 70.5k/s |
| `parse_record[frontdoorwebapplicationfirewalllog]` | 98.4k/s | 125.6k/s |
| `JsonlSink.write_bodies` (`WEBPRINT_BENCH=1 pytest -s -k bench_sink tests/test_perf.py`, 5 runs) | 62.6k–65.2k rec/s | 59.0k–64.0k rec/s |

Content-hashed ids cost about 1 µs per App Service record. `redact_match_value` is memoised for values up to 512 characters, and `_store_qdigest` reads three fields through a cached key plan, so the sink path stays within a few percent. Whole stages are unchanged within noise. The report digest changed because detection changed, not because of the worker count: `tests/test_parallel.py` checks that.

## 13. Cost of asset engagement (`report.assets`, December 2026)

`report.assets` (DESIGN.md 27) adds the `origin_rid2` JOIN patch, the 17-slot rid vector,
`edge_rm` and `rid_rules` in REDUCE, per-cell accumulators in FPRINT (`ip:` sessions) and
`AssetPop` / `build` in the parent. Measured 2026-12-19 on the same 4-core machine, one after the
other, with nothing else running: the tree before the change (`git archive HEAD`) against the
working tree, `webprint bench --records 200000 --workers 1 --json orjson --micro`:

| Measure | Before | After |
|---|---|---|
| baseline rec/s (1 worker) | 6,346 | 6,467 |
| detect s | 20.51 | 20.17 |
| detect.map / detect.join s | 10.25 / 3.29 | 9.93 / 3.14 |
| detect.reduce s (REDUCE stage) | 4.00 | 4.08 (+2%) |
| detect.fingerprint s (FPRINT, cells included) | 1.57 | 1.59 |
| `SessionAcc.add` | 1.17M/s | 1.19M/s |
| `fingerprint_agg` | 14.2k/s | 14.0k/s |
| `parse_record[frontdooraccesslog]` | 27.6k/s | 26.1k/s |
| peak RSS (parent) | 295 MB | 314 MB |

Every difference is within run-to-run noise except peak RSS (+19 MB, the per-address cells and
the thin `T_RID` tallies). The REDUCE gate (+8%) holds; the prototype measured +5% for
`add` + `_rid` + `finish` on the e2e estate (min of 5 runs) and +4.4% `SessionAgg` wire bytes
(gate +5%). The bench digest changes (`c493e05c…` to `e98f25ac…`) because the report gains
`assets` and the 25.5 correction, not because of the worker count (`tests/test_assets.py` checks
workers 1 against 3 on the demo).

Report size: on the docker e2e estate (seed 7, the live day) `report.assets` is 59 KB of a
14.8 MB canonical report (+0.4%: 7 rows, 128 columns, 288 cells); the targeted 203.0.113.150 run
carries 4.6 KB. On the demo it is 58 KB. The parent's `AssetPop` and `build` took under 10 ms in the prototype (DESIGN.md 27.8).
The browser fold's memory per cell (567 B, above the 300 B design gate) and the lowered
high-cardinality limit are in `splunk/PERFORMANCE.md` ("Asset engagement"); `assets_enabled =
false` removes the cost.

## 14. Cost of live job details (progress v2, December 2026)

Progress v2 (splunk/DESIGN.md 8.4) is a side channel: the reports, states and digests are the
same bytes with it on and off (`test/progress.test.mjs` T1 and `tests/test_progress.py`).

| Measure (demo IR, browser engine in Node, 4 cores, median of 6) | Off | On |
|---|---|---|
| `EngineSession.detect` (full run, detail on) | 3.51 s | 3.36 s |
| snapshots sent per detect | 0 | 19 |

The difference is run-to-run noise (well under the 1 % budget). The cost is bounded by design:
hot loops only bump an integer and call `tick()` every 1 024 items (one `performance.now()` per
call), a snapshot (≤ 2 KB of JSON) is built at most every 250 ms, and the page re-renders the
panel at most every 250 ms. With `--progress` the Python CLI adds `eta_secs` and a few dict keys
per emitted line (at most every 0.5 s); without it (`silent(None)`) nothing is computed.
