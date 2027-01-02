# webprint: design

Webprint applies the PLoB approach (*Post-Logon Behaviour Fingerprinting and Detection*,
Splunk, Aug 2025) to **Azure web logs**, as diagnostic settings stream them to Azure Event
Hubs:

* `FrontDoorAccessLog` (Azure Front Door, Standard/Premium and classic);
* `FrontDoorWebApplicationFirewallLog` (the Front Door WAF);
* `GatewayLogs` (API Management);
* `AppServiceHTTPLogs` (App Service);
* since 0.1.7, `ApplicationGatewayAccessLog` / `AGWAccessLogs` and
  `ApplicationGatewayFirewallLog` / `AGWFirewallLogs` (Azure Application Gateway and its WAF;
  section 31).

It is the third sibling of fortiprint (FortiGate traffic) and entraprint (Entra ID sign-ins).
It keeps their pipeline, their detection rules and their analyst, and takes the more mature
entraprint code as its starting point. What changes is the entity (a client IP, an API key, a
user or a source network rather than an identity) and the signals.

PLoB asks *once someone logs on, what do they do?* Webprint asks the same of a web client:
**once it reaches the estate, which hosts, routes and APIs does it touch, how fast, with what
client, what did the WAF say, and what came back?**

This document is the contract between the modules. Every public object that crosses a module
boundary is defined here with its exact fields, so the modules can be written in parallel.
Where this document and the code disagree, fix one of them; do not let them drift.

Scale is part of the contract, not an afterthought: the inputs run to hundreds of millions of
records a day. Section 2 says how every stage streams, how the work is split across processes
without changing a single byte of the output, and which numbers the implementation must reach.

Contents:

1. Pipeline
2. Performance and scale (execution model, budgets, targets)
3. Package layout and import rules
4. Configuration (`config.py`)
5. Parsing (`parser.py`, `route.py`, `waf.py`)
6. Correlation and enrichment (`correlate.py`, `enrich.py`)
7. Entities and sessions (`sessionize.py`)
8. Aggregates (`aggregate.py`)
9. Profiles (`baseline.py`)
10. The fingerprint and its signals (`fingerprint.py`)
11. Tokens, embedding and the vector store (`embed.py`, `vectors.py`, `store.py`)
12. Detection, state and tuning (`engine.py`)
13. Pattern identification (`patterns.py`, `motifs.py`, `archetypes.py`, `campaigns.py`, `sketch.py`,
    `extras.py`)
14. The report
15. Analyst (`analyst.py`)
16. Catalogue (`catalogue.py`)
17. Graph, progress, Event Hub (`graph.py`, `progress.py`, `eventhub.py`)
18. Synthetic estate (`synth.py`)
19. Command line (`cli.py`)
20. Testing plan
21. Known gaps
22. Phase 2: the Splunk app (not built now)
23. Size budget and build order
24. Targeted runs: one IP or range (`target.py`)
25. Threat IPs: per-IP metrics (`ipstats.py`)
26. CISA rule indicators (`webprint/rules`, `cisa.py`)
27. Asset engagement (`assets.py`)
28. Splunk context (`context.py`, `context_spl.py`)
29. IP allow-list (`allowlist.py`)
30. Reaction to failures, AI fidelity and High-fidelity Threat IPs (`react.py`, `aifid.py`, `hifi.py`)
31. 0.1.7: Application Gateway, traffic features, payload structure, ARTEX worker IDs and
    self-naming, KQL export (`parser.py`, `traffic.py`, `marks.py`, `artex.py`, `kql.py`)

---

## 1. Pipeline

```
Event Hub  {"records": [...]}, a bare [...] array, NDJSON, or one record per line
        │  eventhub.py     partition-parallel consumers → redacted hourly JSONL files
        │                  (web-YYYYMMDDTHH-p<partition>.jsonl; optional extra sources to
        │                  x-YYYYMMDDTHH-p<partition>.jsonl), write-then-checkpoint in bulk
        │  jsonio.py       byte-range chunks at line boundaries; orjson when installed
        │  parser.py       record → WebRequest (afd, apim, app) or WafHit (waf); case-insensitive,
        │                  both APIM shapes, secrets and PII dropped, cheap rejects first,
        │                  exact de-duplication (batch) or time-bucketed (streaming)
        │  route.py        host, path, route template (/orders/{id}), query keys, ids, classes
        │  waf.py          ruleName → (ruleset, group, rule id), action normalised, per-request verdict
        │  extras.py       optional Defender / Key Vault / Entra / Graph records → ExtraEvent
        │                  → per-key episodes (never sessions; kill-chain inputs, section 13.9)
        ▼
  correlate.py             AFD access ⋈ WAF on trackingReference (exact), AFD ⋈ APIM on X-Azure-Ref
        │                  (exact), AFD ⋈ App Service (heuristic), origin-direct marking;
        │                  sort-merge join shards in batch, TTL buffers in streaming
  enrich.py                optional ASN / country (mmdb), threat-intel CIDRs
        ▼
  sessionize.py            views per request: primary entity (ip:/key:/user:/origin:) + copies
        │                  (ip: copy of an API call, net: copy of a hostile request);
        │                  idle_gap 30 min, max_session 4 h, whole session
        ▼
  aggregate.py             SessionAcc: incremental accumulators, one edge per (host, METHOD, route)
        │                  + session context + MotifAcc (step motifs, gap histograms, retries,
        │                  attack stages); then across sessions: drop_benign_nets,
        │                  mark_distributed, mark_waf_then_success
        ▼
  baseline.py              per-entity history (routes, hosts, methods, UA families, JA4,
        │                  networks, APIs, hours) learned from successful requests only;
        │                  global popularity of routes, UAs, JA4; which sites sit behind Front Door
        ▼
  fingerprint.py           Key Signals (novelty / pace / structure) first, then the summary
        │                  → text (for the analyst) + weighted tokens (for the embedder)
        ▼
  embed.py / store.py      2048-d signed hashing embedder (sparse) → exact sparse cosine store:
        │                  memory-mapped CSR/CSC segments, duplicates collapsed, blocked scoring
        ▼
  engine.py                OUTLIER: best baseline match < outlier_threshold
        │                  CLUSTER: near-identical sessions from ≥3 different /24s, carrying signals
        ▼
  patterns.py …            PATTERN: known-pattern library match for every session (attack and benign)
  archetypes.py            archetypes of all sessions (spherical k-means): emerging / vanished / drift
  motifs.py                motifs shared by many unrelated entities, novel motifs
  campaigns.py             CAMPAIGN: sessions linked across entities, networks, days, categories;
        │                  kill chain joined with the extra-source episodes (3 h window)
        ▼
  analyst.py               context-aware triage: heuristic (offline) | Claude (JSON-schema output)
```

`parallel.py` runs the stages from `parser` to `embed` as a map-shuffle-reduce over a process
pool (`--workers N`, default all cores), and `engine.py` fans detection out over the same pool.
`--workers 1` runs the same plan in one process. Section 2.3 has the plan.

### Why whole sessions, not the first 15 minutes

fortiprint fingerprints the first 15 minutes, as PLoB does. Webprint scores whole sessions
(`window=0`), like entraprint, but caps them at `max_session` (4 h). A crawler that works slowly
for three hours, or a web shell polled once a minute, would be cut to a few harmless requests by
a 15-minute window. The 4-hour cap stops an always-on client (a partner integration, the mobile
app's API key) from forming one endless session. `--window 900` restores the PLoB behaviour.

### How PLoB concepts map to web logs

| PLoB (Windows)                   | webprint (Azure web)                                                         |
|----------------------------------|-------------------------------------------------------------------------------|
| User + host identity             | Client IP (`socketIp`), API subscription, APIM/App Service user, source network |
| Logon event 4624                 | First request after `idle_gap` without requests                               |
| Process tree (4688)              | Edges: (host, method, route template) with status classes, WAF verdicts, bytes |
| Novel command line for this user | A route, host, API operation, method, UA family or JA4 this entity never used |
| Rapid execution                  | Routes per 10 s, requests per 10 s, metronomic polling, failure bursts        |
| Many child processes             | 404 sweeps, sensitive paths, WAF rule families, BOLA id sweeps, key guessing  |
| Neo4j graph                      | `graph.py`: Client → Session → Route → Host, Session → WafRule                |
| text-embedding-3-large + Milvus  | Local hashing embedder + exact sparse store; nothing leaves the box           |
| Outlier < 0.92 / Cluster > 0.99  | Same two rules (`webprint tune` for the outlier threshold)                    |
| Context-aware AI analyst         | Prompt changes with the anomaly type; JSON output with risk score             |

---

## 2. Performance and scale

Web logs are large. A mid-size estate sends tens of millions of records a day through Event Hubs;
a large one sends hundreds of millions. Both siblings were built for tens of thousands of
sessions: entraprint keeps every parsed record (about 9 KB each), fortiprint's `tune` builds a
dense N x N matrix, and neither bounds its profiles. Webprint is designed for the large case from
the start. Every module follows the rules in this section, and the interfaces in sections 3 to 19
are written to allow them. Where a later section describes *what* is computed, this section
describes *how* it is computed at scale; the result must be the same either way.

### 2.1 Rules

1. **Stream.** Records flow through generators from the file (or Event Hub batch) to the session
   accumulators. No function on the data path returns a list of records, items or requests, and
   no input file is read whole (a `.json` file holding one big array is split element by element,
   section 5.1). The list-returning helpers that remain (`correlate()`, `sessionize()`,
   `aggregate()`) are small-input conveniences for tests and `show`, built on the same streaming
   code.
2. **One pass per stage, sort-merge between stages.** Stages exchange compact tuples through
   sorted runs and k-way merges, never through a global in-memory index.
3. **Compact state.** Per-session state is an incremental accumulator (`SessionAcc`, 2.2), not a
   list of requests. Hot objects are `NamedTuple`s or `__slots__` classes; inner loops use tuples
   and dicts, not dataclass construction; repeated strings are interned.
4. **Bound everything.** Every structure that grows with input has a cap, a TTL or a time-bucketed
   rotation, and counts what it dropped (2.6). Nothing is unbounded "because it is usually small".
5. **Cheap first.** Reject what can be rejected before parsing what does not need to be parsed;
   cache pure functions; run a regex only after a cheap test says it may match (2.4).
6. **Same answer at any scale.** Parallelism, caching, gating and spilling are invisible in the
   output: `--workers 1` and `--workers N`, with or without orjson, give byte-identical reports
   and state (2.3.7).

### 2.2 Streaming single pass and the memory model

The data path is one pass:

```
record bytes ─► loads ─► parse + redact ─► route/classify ─► enrich ─► correlate ─► views
                          (one read of       (cached)          (cached)   (join stage)
                           the dict)
             ─► sessionize ─► SessionAcc.add ─► SessionAcc.finish ─► SessionAgg
                (one entity     (incremental,     (once per session)
                 open at a       O(1) per view)
                 time in batch)
```

The record dict is read once, by a cached key-shape map (section 5.6), and dropped as soon as the
`WebRequest` exists. A `WebRequest` is dropped as soon as its last view has been added to its
accumulator. Only bounded samples survive (ids, examples, routes per sensitive family).

**Memory** is O(open sessions + join buffer + aggregates):

| Holder | Batch mode | Streaming mode (`watch`) |
|---|---|---|
| Open sessions | one entity at a time per reduce task (input is sorted by entity) | entities active within `idle_gap`, capped at `max_open_sessions` |
| Join buffer | one `t:` group; for a `b:` group (a busy route over the whole window) only the heuristic-join time window, as the group is streamed into the sweep (section 6.1) | `join_ttl` of event time, capped at `join_buffer_max` |
| De-duplication | none (duplicates are adjacent after the sort) | `dedup_horizon` of event time, time-bucketed (2.6) |
| Spill buffers | `spill_records` wire tuples per task over all destinations; `merge_fanin` decoded frames (about 64 KB of marshal each) per merge | — |
| Aggregates | spilled per partition; the parent holds compact projections only | sessions closed since the last poll |

**Wire tuples.** `WebRequest`, `WafHit` and `WafVerdict` are `typing.NamedTuple`s (section 5).
`parser.wire(item)` turns one into a plain tuple (the nested verdict becomes a plain tuple too)
and `parser.unwire(t)` turns it back. Plain tuples of `str`, `int`, `float`, `bool` and `None` go
through `marshal`, the fastest serializer in the standard library; marshal format 4 keeps
interned strings interned and writes repeats as back-references, so a run of requests to the same
host stores the host once. A wire tuple is about 400 bytes in memory, most of it shared, interned
strings.

**`SessionAcc`** (`aggregate.py`) is the accumulator behind every `SessionAgg`. It is a
`__slots__` class; `add(r, view)` is O(1) amortised and `finish(cfg) -> SessionAgg` builds the
schema-v1 aggregate of section 8.2. Layout:

| Slot | Type | Bound |
|---|---|---|
| `entity`, `kind`, `display`, `start`, `last`, `n`, `truncated` | scalars | — |
| `c` | one flat `dict[(field_no, value), int]` for every counter dict of `SessionAgg` (categories, hosts, methods, status classes, UA families, JA4s, IPs, nets, APIs, errors, WAF groups/rules/modes/actions, ...) | 64 values per field, then further values are counted under `"(other)"` |
| `edges` | `dict[(host, method, route), EdgeAcc]` | `edge_cap` (2048); later new edges merge into one `(other)` edge |
| `tw`, `rw`, `fw` | `collections.deque`s of timestamps (tempo), `(ts, route)` pairs plus a route → count dict (burst routes), 401/403 timestamps (failure burst); each keeps only the last `burst_window` / `failure_window` seconds | window length |
| `ok` | one `dict[field_no, set[str]]` for the `ok_*` lists | `profile_set_cap` per field |
| `routes`, `r404` | sets of distinct non-static routes and 404 routes | 65 536, then counted only |
| `sens`, `sens_ok`, `payloads`, `xff`, `direct`, `threat`, `waf_vars`, `peers`, `targets` | small dicts/sets | the caps of section 8.2 |
| `attack_seen` | bool, for `s5xx_after_attack` | — |
| `aw` | `deque` of `(ts, route)` pairs plus a route → count dict over `agentic_window` (`routes_window`, section 13.2) | window length |
| `mot` | a `MotifAcc` (section 13.2): previous step symbol and run, rolling n-gram ints, two per-session Space-Saving summaries (class and route motifs), the first 24 symbols, a 16-bucket gap histogram, per-route retry/variant state, stage first-times and counts, uploaded routes, ASP.NET counts | 32 counters per summary; route state `edge_cap` entries with 64 variants each; 8 uploaded routes |
| `agent` | count of requests whose raw UA matched `cfg.agent_uas` (cached per distinct UA) | — |

`EdgeAcc` (`__slots__`): the integer counters of `Edge`; `first`, `last`; Welford's running
`(k, mean, m2)` over the gaps between its requests (so `iv_mean`/`iv_cv` need no timestamp list);
`ids` (set, exact up to 4 096 values, then only counted), `last_id`, `mono_up`, `mono_pairs`;
`qsets` (set of query-key tuples, 64); `qkeys` (set, 16); `errors` (dict, 16 reasons); `ivh`, the
sparse interval histogram of section 13.2 (`bucket → [n, sum, sumsq]`, 32 buckets, then
`ivh_over`). A typical browsing session costs 3-7 KB with its motif state; an edge about 450 bytes.

Accumulators assume `(ts, id)` order. Batch mode guarantees it. In streaming mode the Correlator
releases requests in `(ts, id)` order (section 6.1); a request that arrives later than its
session's last request is still counted, but does not enter the sliding windows or the interval
statistics (`stats["late_folded"]`).

### 2.3 Parallel map-shuffle-reduce

Batch commands (`baseline`, `detect`, `show`, `export`, `graph`, `bench`) run this plan
(`parallel.py`). `--workers N` (default `os.cpu_count()`) sets the process pool size; **`--workers
1` runs the very same stages in-process**, one after another, with the same chunking, sort keys,
spill format and merges (runs below `spill_records` stay in memory). There is one code path.

```
MAP      one task per input chunk (in parallel)
         read lines of a byte range ─► loads ─► category / probe / allow rejects ─► parse + redact
         ─► route + classify ─► enrich ─► wire tuple
           ├─ needs an exact or heuristic join ─► join runs, keyed t:<trackingRef> or b:<host>|<path>
           ├─ AFD request forwarded to an origin, APIM call to an App Service ─► a b-fact (small)
           ├─ needs no join ─► views() ─► entity runs, keyed by partition group
           └─ extra-source record (section 13.9) ─► ExtraEvent ─► x: runs, keyed x:<source>|<key>
JOIN     one task per join shard (in parallel)
         k-way merge by (key, ts, id, seq) ─► drop adjacent duplicates
         t: groups ─► join 1 (WAF verdict, WAF-only requests), join 2 (X-Azure-Ref)
         b: groups ─► joins 3 and 5 by a two-pointer sweep over time ─► patches
         join-4 flags, views() ─► entity runs; patches ─► entity runs
REDUCE   one task per entity partition (in parallel)
         k-way merge by (group, entity, ts, id, rank, seq) ─► apply patches ─► drop duplicates
         ─► sessionize (one entity open) ─► SessionAcc ─► SessionAgg ─► drop_benign_nets (per group)
         ─► aggregate spill + projections
         x: runs of the partition ─► EpisodeAcc per key ─► qualifying episodes (section 13.9)
PARENT   merge projections: mark_distributed, the WAF block index, BatchStats, popularity
         as-of tables, site_via, window_start; collect qualifying episodes
FPRINT   one task per entity partition (in parallel)
         apply marks ─► fingerprint (in order per entity for a baseline) ─► tokens
         ─► PatternView ─► library match ─► motif observations to MOTIF_SHARDS runs,
            campaign candidates (section 13)
         ─► embed when the stop-list is known ─► prototype scores, archetype assignment
         ─► row spill + fingerprint spill
PARENT   k-way merge of rows by (start, entity) ─► store segment (baseline) or detect
         (query blocks fanned out to the pool over memory-mapped segments) ─► clusters
         ─► motif shards (one task each) ─► archetypes (fit at baseline; drift / emerging at
            detect) ─► campaign linking ─► kill chain ─► report
```

#### 2.3.1 Chunks

Inputs are expanded and sorted by path (section 5.1). A plain `.jsonl`/`.ndjson` file is cut into
byte ranges of `chunk_bytes` (64 MiB) at line boundaries: a range `[start, end)` skips the
partial line at `start` (it belongs to the previous range) and reads every line that *starts*
before `end`. A `.gz` file, or a `.json` file holding an array or one object, is one chunk (neither can be
split without reading it); a `.json` file whose first non-blank line is a complete JSON value is
NDJSON (Azure Monitor's storage archive writes `PT1H.json` that way, often GBs an hour) and is
split like a `.jsonl` file (`jsonio.json_kind`). Chunks are numbered in path and offset order; the number depends on the input and
`chunk_bytes` only, never on `--workers`. Every item carries `seq = (chunk_no, line_no,
item_no)`, its position in the input, which breaks all ties and decides which duplicate is kept.
Event Hub capture through `consume` writes hourly JSONL files, one record per line, so a day of
input splits into many chunks; operators who archive with `--gzip-after-hours` get one chunk per
file and should keep hourly files.

#### 2.3.2 Keys, shards and partitions

Shards are chosen by a **stable** hash: `zlib.crc32(key.encode()) % n` (never Python's `hash()`,
which is salted per process). Join shards (`join_shards`, default 64) and entity partitions
(`partitions`, default 64) are fixed counts independent of `--workers`; results do not depend on
them either (tested with 1, 7 and 64).

* **Join key.** AFD access rows and WAF rows: `t:<trackingReference>`. APIM rows with an
  `X-Azure-Ref` header: `t:<that value>` (it is the AFD trackingReference). App Service rows
  flagged `via_afd` or `via_apim`: `b:<CsHost>|<stem>`. Everything else needs no join and goes
  straight to the entity runs.
* **b-facts.** An AFD request with `origin_forwarded`, and an APIM request with a backend host
  when `apim_vips` is set, also emit a small fact `(b-key, ts, id, latency, ua_family, and the
  group and entity of its primary view)` to the b: shard. The fact is all the heuristic join needs, so the
  full request travels only once.
* **Partition group.** `ip:` and `net:` entities are grouped by network: `net_key(ip, asn)`
  (section 6.2), so an `ip:` session and the `net:` session of its network meet in one reduce
  task, which makes `drop_benign_nets` local. `key:`, `user:` and `origin:` entities are their own
  group. The partition is `crc32(group) % partitions`.

#### 2.3.3 Joins placed so that the answer is identical

* **Join 1 (WAF ↔ access) and join 2 (APIM X-Azure-Ref ↔ AFD)** happen in the t: shard, where
  every row of one trackingReference is adjacent after the merge. The `join_ttl` rule of section
  6.1 is applied to the timestamps of the group, so a group is never cut by a chunk boundary or
  by arrival order: rows of one request that were in different chunks, files or worker processes
  meet here. After joins 1 and 2 the request's `hostile` value is final, so `views()` (including
  net copies and the ip copy of an API call) runs here.
* **Joins 3 and 5 (heuristic)** happen in the b: shard. Its group is sorted by time; a
  two-pointer sweep keeps only the AFD/APIM facts inside the window of section 6.1 (latency is
  capped at 240 s for the window), so memory is bounded by one route's requests within that
  window.
  App Service rows live in the b: shard, get `ref`/`corr` there, and leave through `views()`.
  The AFD and APIM sides receive their results as **patches** `(target entity, ts, id, fields)`
  routed to the target's partition and sorted just before the target (`rank` 0 before 1).
  Patches update the primary view only; copies carry the fields known when they were made
  (documented in section 21). A patch without a target (the request was dropped, e.g.
  allow-listed) is discarded and counted (`patch_orphans`).
* **Join 4** needs no partner and is computed at map time, except the APIM `direct` flag under
  `apim_behind_afd`, which depends on join 2 and is set in the t: shard.
* **De-duplication** in batch mode is exact and costs no memory: redelivered records are
  identical, so they share key, `ts` and `id` and are adjacent after a merge; the first by `seq`
  is kept. Streaming mode uses the time-bucketed set of 2.6.

`correlate()` (section 6.1) is the join stage run on one in-memory shard, and the reference the
tests compare against.

#### 2.3.4 Spills and merges

A map or join task buffers up to `spill_records` wire tuples per destination and over all its
destinations together (past that, the largest buffers are written until half the budget is
free), sorts each buffer by its sort key, and appends it as a **run** to the task's spill file
for that shard or partition.
Records are stored with the sort key first, `(sort key..., seq, payload)`, so `heapq.merge`
compares plain tuples without a key function, and `seq` guarantees the payload is never compared.
A run is a sequence of frames: a 4-byte little-endian length and `marshal.dumps(list of up to
256 records, 4)`, optionally `zlib` level 1 (`spill_compress`); after a run's first frame the
record count follows the previous frame's size so a frame is about 64 KB of marshal. A merge
holds one decoded frame per open run, so it holds at most about `merge_fanin` x 64 KB of
marshal (decoded, roughly 5-10 times that) whatever the input size. Spill files live in
`spill_dir` (default: a fresh `tempfile.mkdtemp`, removed at the end even on error; it needs
about 1.5 x the uncompressed input size at peak). A merge with more than `merge_fanin` runs
first merges groups of runs into longer runs. marshal data is trusted only because the process
wrote it to a private directory a moment earlier; it is never a persistent or exchanged format.

#### 2.3.5 Cross-session work and fingerprinting

Reduce tasks spill their `SessionAgg`s per partition, sorted by `(start, entity)`, as
`SessionAgg.to_wire()` tuples (field values in declaration order, edges as tuples; marshal
copies them, and no per-key dict is built: `to_dict` is the persistent form), and return
small **projections** to the parent: thin `net:` sessions for `mark_distributed`
`(session_id, start, mode, targets, cluster key)`; WAF-blocked `(entity, /24, route, host, ts)`
entries for `mark_waf_then_success`, capped at 1 000 000 and kept earliest first; per-route and
per-UA distinct-entity counts for `BatchStats` (entities never span partitions, so counts add);
the first `popularity_cap` `(start, entity)` first-uses of every route/UA/JA4 (for in-order
baselines); per-site `[via, total]` sums; and the minimum start. The parent merges them and
writes one broadcast file. The FPRINT pass then streams each partition's aggregates again,
applies `distributed` and `waf_then_success` marks, and fingerprints:

* **detect / extend**: against the loaded profiles plus the broadcast `BatchStats`; it embeds at
  once with the state's frozen stop-list.
* **build (`fingerprint_in_order`)**: per-entity novelty needs only that entity's earlier
  sessions, which sit in the same partition in start order, so the running profile of one entity
  is built, used and released. Store-wide rarity needs "how many other entities had used this
  route before this session": the broadcast first-use table answers it exactly, because the
  capped popularity set of section 9 always holds the first `popularity_cap` entities in
  `(start, entity)` order. `fronted()` uses the whole baseline's `site_via` (section 12.3). The
  stop-list depends on all fingerprints, so FPRINT writes tokens and per-partition document
  frequencies; the parent learns the stop-list; an EMBED pass turns the token spills into rows.

The parent merges row spills by `(start, entity)` and never holds all fingerprints: it keeps the
store's columnar metadata and reads the fingerprint spill (`marshal` frames with an offset index)
only for the anomalies it reports.

#### 2.3.6 Pattern work

The pattern layers of section 13 follow the same rules. Per-session work (step symbols, motifs,
timing, retries, stages, the `PatternView` and the library match) runs where the session is, in
REDUCE and FPRINT. Work across sessions is placed so that its result does not depend on how
sessions were split: motifs are shuffled to `MOTIF_SHARDS` (16) fixed shards and counted in
`(start, entity)` order, because a bounded Space-Saving summary is not associative and is
therefore never merged; per-archetype token counts and learned prototypes are integer and
fixed-point sums; exemplars and samples are exact top-k under total orders; HyperLogLog, KMV and
count-min structures merge by max, union or addition. The parent fits archetypes, links campaigns
and joins the kill chain on compact tuples only (section 13.11).

#### 2.3.7 Parity

`workers=1` and `workers=N` give byte-identical reports and state, because:

* chunking, `seq`, shard and partition choice depend on the input and the config only;
* every stage output is a deterministic function of its sorted input; merges are total orders;
* every float sum runs in a fixed order (per session: sorted request order; per score: ascending
  column order, section 11.3); no BLAS call is on a scoring path (archetype centroids and
  pattern prototypes are scored as tiny segments with the same bincount); integer counts are
  merged by addition, float sums across partitions are fixed-point integers;
* the parent combines partition results by sorting, never in completion order (`imap`, not
  `imap_unordered`, or an explicit sort);
* nothing in a report or state file records workers, timings, paths of spill files or hostnames;
  throughput goes to `--progress` and to `bench` only.

`test_parallel.py` runs a 10 000-record synthetic estate through baseline + detect with
`workers` in {1, 3}, `partitions`/`join_shards` in {1, 7} and a `chunk_bytes` that cuts files
mid-way, and compares report and state bytes (pattern outputs and the `patterns/` state
included); it also checks that an NDJSON `PT1H.json` split by byte ranges gives the same report
as read whole. `bench` checks the report digest for every worker count it runs and
fails loudly on a mismatch.

Processes use `multiprocessing.get_context("fork")` on Linux and `"spawn"` elsewhere. Workers get
the `Config` dict through the pool initializer, which compiles the regex tables and opens the
broadcast and store files once per process; no result depends on inherited state. The pool is
a `ProcessPoolExecutor` behind a `multiprocessing.Pool`-like `WorkerPool` (`imap`, `close`,
`join`, `terminate`): when a worker dies (OOM kill, crash, `os._exit`) every pending task fails
with `BrokenProcessPool`, raised as `parallel.WorkerDied`, so the stage's clean-up runs and the
command exits with an error instead of waiting forever.

### 2.4 Fast paths

1. **JSON.** `jsonio.loads` is `orjson.loads` when the `[fast]` extra is installed and
   `WEBPRINT_NO_ORJSON` is not `1`, otherwise `json.loads`; both give the same Python objects for
   every input: orjson's errors (lone surrogates, `NaN`, `1e400`) fall back to `json.loads` for
   that body, and so does any body in which orjson returned a float at or beyond
   [-2^63, 2^64), because current orjson widens an integer beyond 64 bits to a float where
   `json` keeps the int (a cheap walk over the parsed values, about 1.5 us a record). Lines
   are read as `bytes` and handed to `loads` without decoding. Anything a user or a test compares (reports, state, exports, synth output) is
   written with the standard library (`json.dumps(..., sort_keys=True, separators=(",", ":"))`
   where compact), so output bytes never depend on orjson; orjson's `dumps` is used only for
   the consumer's raw sink lines, which are inputs, not results.
2. **Time.** `parse_time` does no `datetime` work per record: the first 19 characters
   (`2026-12-14T02:15:00`) are looked up in a dict of epoch seconds (8 192 entries, cleared when
   full); on a miss a days-from-civil formula computes it. The fraction (up to 7 digits, cut to
   microseconds) and an optional `+hh:mm` offset are applied as `(epoch * 1_000_000 + micros -
   offset * 1_000_000) / 1_000_000`, which is bit-identical to `datetime.timestamp()` on the same
   string (tested on a corpus that includes offsets, leap days and 7-digit fractions).
3. **Key shapes.** Records of one category from one diagnostic setting have the same keys.
   `parser._shape(keys)` (an LRU of 1 024 key tuples) maps each canonical field to the actual key
   spelling, so the case-insensitive read of section 5.6 is a handful of `dict.get` calls, with no
   lower-cased copy of the record.
4. **Regex tables.** Every pattern is compiled once at import or at first use of a config.
   Families are combined into single alternations with named groups: all `SENSITIVE_ROUTES` (plus
   `cfg.sensitive_routes` as `custom`), all `LOGIN_ROUTES`, all payload markers, `SCANNER_UA` and
   `SCRIPTED_UA`. One `search` returns the family. A cheap gate runs first: the payload
   alternation runs only when the path or query contains a character from `'"<>$;|()%\\` or
   `..`, or one of the literals `passwd`, `win.ini`, `169.254.`, `metadata.`, `union`, `select`;
   sensitive families run only when the path contains `.` or one of the family stems (a
   precomputed `frozenset` of first segments such as `wp-admin`, `actuator`, `cgi-bin`). Tests
   assert gated == ungated on the synthetic corpus and a fuzz corpus.
5. **Memoised pure functions** (`functools.lru_cache`, C-implemented):

   | Function | Cache | Why it hits |
   |---|---|---|
   | `route.template(path)` | 131 072 | static assets, pages without ids |
   | `route._segment(seg)` (placeholder class of one segment) | 65 536 | ids miss the path cache but segment words repeat |
   | `route.classify(method, path, query)` without the payload part | 131 072 | |
   | `config.ua_family(ua)` | 65 536 | a few thousand distinct UAs per day |
   | `NetClassifier.contains` / `match` per CIDR list | 262 144 | client IPs repeat within sessions |
   | `config.subnet_of(ip, v4, v6)`, `config.is_bogon(ip)` | 262 144 | |
   | `enrich.Enricher` lookups | 262 144 | |
   | `waf.parse_rule_name`, `waf.normalise_action` | 4 096 | a few hundred rules |
   | `embed.token_hash` | 262 144 | |
   | session-id timestamp formatting | 65 536 | |
   | `config.is_agent_ua(ua)` (`cfg.agent_uas` substring test on the raw UA) | 65 536 | as `ua_family` |
   | `extras` verb classification of a command line, `route.template` of Graph paths | 65 536 | tools repeat |

   Cache sizes are module constants; `bench --micro` reports their hit rates.
6. **Interning.** `sys.intern` on host, resource, method, route, category, UA family, status
   class, cache status, TLS and HTTP versions, API, operation, subscription, error codes, WAF
   group/rule/action/mode, country and JA4. Interned strings make dict keys cheap to hash and
   compare, and marshal stores them once per frame.
7. **Rejects before work** (each counted in `parse_stats`):

   | Order | Test | Cost avoided |
   |---|---|---|
   | 1 | category not in `cfg.categories` (alias dict on the raw `category`) | everything |
   | 2 | classic AFD shield copy (`isReceivedFromClient` false) | everything else |
   | 3 | health-probe UA: a `bytes`/`str` `in` test for the probe stems, then the regex | route work, joins |
   | 4 | AFD/WAF row from an `allow_cidrs` client (cached CIDR test on the IP fields) | route work, joins; App Service and APIM rows from such clients continue, they feed `origin:`/`key:` |
   | 5 | static asset: extension in `STATIC_EXT` | id extraction (BOLA ignores static routes); sensitive and payload checks still run behind their gates |
   | 6 | kinds filter (`cfg.wants`) at view time | shuffling views nobody will analyse |

8. **Motifs as integers.** `motifs.step_symbol` is a lookup in a table prebuilt over `(flags &
   STEP_MASK, status class, WAF state)`; route steps are edge insertion indexes; n-grams are
   packed `int`s; gap buckets come from `bisect` on a precomputed edge table. Motif strings are
   built only in `finish()`, for the top few (section 13.2).
9. **Compiled patterns.** The library is compiled once per config into opcode tuples over a flat
   feature array, with a gate bit set per pattern; a session is tested only against patterns
   whose gate intersects its signal and UA-class bits (section 13.4.3).
10. **Redaction without copies.** `redact_record` builds the output from a per-category allow-list
   of keys (by key shape, item 3) instead of deep-copying and deleting; headers are filtered by a
   precomputed lower-cased allow-set.

### 2.5 Vectors and detection at scale

The store of section 11.4 is built for millions of rows and the detection of section 12.4 for a
million live sessions:

* **Layout.** The store is a list of immutable **segments** of up to `segment_rows` (262 144)
  rows. Each segment holds CSR (`indptr` int64, `indices` int32, `data` float32) and an inverted
  index (CSC: `col_ptr` int64, `col_rows` int32, `col_data` float32), written as `.npy` and opened
  with `numpy.load(mmap_mode="r")`, so every worker process shares the same pages. Metadata is
  columnar: `start` float64, `entity` int32 (into an entity string table), `kind` uint8,
  `signals` uint64 (a bit per `SIGNAL_KINDS` entry), `max_severity` uint8, `alive` bool. A
  session_id is `entity@start`, so it is derived, not stored. About 22 bytes per row plus about
  8 bytes per non-zero, twice.
* **Exact duplicates collapse.** Rows with identical content (a hash of `indices` and `data`
  bytes) inside a segment are stored once, with `mult` (uint32) and the first eight member rows in
  age order. Scores are computed per unique vector and expanded: ties go to the older row as
  before, and self-exclusion removes only the query's own member (a group of two identical
  sessions still gives its other member a score of 1.0). Token weights are quantised for this
  reason (section 11.1), and kind `ip` carries no `ip:` tokens.
* **Blocked inverted-index scoring.** Queries are processed in blocks of B (so that B x
  `segment_rows` <= `score_block_cells`, 2^23). For each segment and each query of the block,
  the postings of the query's columns are contiguous slices of the inverted index; they are
  joined with `numpy.concatenate` (in ascending column order), multiplied by the query weight
  in float64 and summed with one `numpy.bincount(..., minlength=unique vectors)` per query:
  one C loop, no dense matrix, no BLAS, and an accumulator of 8 x U bytes that stays in
  cache. (One bincount over the whole block, with a fancy-index gather, gives the same sums in
  the same order and was about 7x slower; docs/PERFORMANCE.md.) Cost is the posting length of
  the query's columns, which is why hot tokens are stopped (section 11.2). The pure-Python
  path does the same sums in the same order on dicts (small stores only).
* **Top-k on unique vectors.** A row's score is its unique vector's score, so the k best rows
  of a query (its own row excluded) lie among the unique vectors scoring at least the
  (k+1)-th best unique score t: each unique vector with an alive row supplies a row scoring
  >= t, and the own row can take away only one. Within one unique vector the oldest k+1 alive
  rows are enough (a per-segment table, cached until rows are added or killed). One
  `numpy.partition` per block finds t, the candidate rows are ordered by `(query, -score,
  row)` with one `lexsort`, and the first k per query are kept. The result is every row
  scoring above the k-th value v plus the oldest rows scoring exactly v, ordered by
  `(-score, row)`, exactly as a selection over all rows (`_score_into_rows`, the reference
  the tests compare against). A query that ties with more than 4 096 unique vectors
  (typically at score 0) is decided on its full row scores instead. A query sharing no column
  with anything still gets the oldest zero-score rows. The best score of the query's own
  entity is read from the same unique scores through the entity's rows (cached per entity),
  so `search_with_own` costs no second pass.
* **Parallel queries.** With `--workers` > 1 `detect` opens a pool for the neighbour search
  when the store's rows are exactly those on disk (`SparseStore.on_disk`); pool workers take
  query blocks, map the store segments, and return `(nn_score, nn_row, own_score, top-k)`.
  Results are placed by query index, so order of completion does not matter.
* **Clusters** are searched only among *eligible* sessions (section 12.4: a severity >= 2 signal,
  `nn_score < cluster_max_nn`), usually a few thousand, but at scale a flood or a spray can make
  tens of thousands of near-identical eligible sessions, and hundreds of millions of links. They
  form a temporary segment scored block by block; links are never listed as Python tuples.
  Each block yields, per eligible session, its number of links to other entities (`deg`), its
  best such link (`best`), and a few node pairs that connect exactly what the block's links
  connect: every query and every linked row is paired with the smallest root among the query's
  links. A block with few links lists them (`nonzero`); a block where more than a quarter of the
  cells are links uses whole-block reductions (masked minimum per query and per row) instead,
  so its cost is O(B x n) whatever the number of links. The distinct pairs feed a union-find in
  the parent (the smaller root wins). Components do not depend on the order of the unions or on
  how the pairs were reduced, so with `--workers` > 1 the blocks are scored in a pool (fork)
  against the identity roots and folded in block order, with the same result. Cluster
  statistics use the star around the centre (the member with the most links): its score row
  gives every member's score to the centre (scores are symmetric). Above
  `cluster_max_candidates` (200 000) eligible sessions the list is cut by `(-max severity,
  start, entity)` and the report says how many were left out.
* **tune** queries at most `tune_max_queries` (5 000) sampled rows (seeded), each excluding
  itself, with the same blocked scoring.
* **Incremental baseline.** `extend_baseline` and `--learn` append a new segment; nothing is
  rebuilt. Removals and upserts flip `alive`. `compact()` (on save when more than
  `max_segments`, 16, exist, or more than 20% of rows are dead) merges segments and recollapses
  duplicates.
* **Archetypes and prototypes** (section 13) are two tiny segments (k <= 64 centroids, P ~ 30
  prototypes) scored with the same blocked bincount in the EMBED pass: B x k and B x P blocks,
  never an all-pairs matrix. Archetype fitting reads a hashed sample of at most
  `archetype_sample` rows; emerging groups use `range_many` over at most
  `emerging_residual_max` unassigned rows.
* **Compact files.** Vectors: `.npy`, memory-mapped. Profiles, popularity and aggregates: gzip
  JSONL (section 12.2), one entity or session per line, so they are streamed in and out.

### 2.6 Bounded growth

| Structure | Bound | When full |
|---|---|---|
| Streaming de-duplication | time buckets of `dedup_bucket` (60 s) by record time; buckets older than watermark - `dedup_horizon` (1 800 s) are dropped; each bucket holds 8-byte `blake2b` digests of item ids, at most `dedup_bucket_cap` (2 000 000) | the overflowing record is kept (never dropped as a false duplicate) and counted (`dedup_overflow`) |
| Correlator buffers | `join_ttl` of event time | above `join_buffer_max` (1 000 000) the oldest entries are released early (`join_forced`) |
| Open streaming sessions | `idle_gap`, `max_session` | above `max_open_sessions` (2 000 000) the longest-idle sessions close early (`forced_close`) |
| `SessionAcc` / `EdgeAcc` | the caps in 2.2 | `(other)` buckets, counted only |
| Profiles: per-entity sets | `profile_set_cap` (512) | the set's name goes into `full` (section 9) |
| Profiles: entities | `profile_ttl_days` (30), and at most `profile_max_entities` (5 000 000) | evicted at the end of build/extend/learn, oldest `last_seen` first (ties: entity), never in the middle of a run, so the result does not depend on chunking |
| Popularity maps | `popularity_cap` (64) entities per key, as 32-bit entity hashes; at most `popularity_keys` (1 000 000) keys | keys beyond the cap live in a count-min sketch (width 2^20, depth 4, saturating uint16 counters, seeded hashes) that counts first sightings per session; it can only over-estimate, so it can only *suppress* a rarity signal, never invent one |
| `BatchStats` | counts saturate at `popularity_cap` | — |
| Caches | the sizes in 2.4 | LRU eviction |
| WAF block index | 1 000 000 entries, earliest kept | `waf_index_truncated` in the report |
| Cluster candidates | `cluster_max_candidates` | cut, counted in the report |
| Cluster links | one block of scores (`score_block_cells`) at a time; links reduced to node pairs per block | never listed whole (a 20 000-session flood has 400M links) |
| Report | `report_max_anomalies` (20 000), by heuristic risk | `anomalies_truncated` in the report |
| Spill directory | about 1.5 x the uncompressed input | checked against free space before MAP; a clear error, not a full disk |
| `MotifAcc` (per session) | 32 Space-Saving counters per motif kind; 24 head symbols; route retry state `edge_cap` routes x 64 variants; 8 uploaded routes; 32 interval buckets per edge | Space-Saving eviction (exact below 32 distinct n-grams); later routes/buckets counted only |
| Motif mining | `motif_capacity` (65 536) Space-Saving counters over `MOTIF_SHARDS`, each with two KMVs (k = 32) and 5 example ids | Space-Saving eviction with error bounds in the report |
| Motif count-min (state) | 2^20 x 4 uint16 | saturates; can only suppress novelty |
| Archetypes | `archetype_k` (48) centres; HLL p = 12 per archetype per day, 60 days | older days folded |
| Emerging candidates | `emerging_residual_max` (200 000) unassigned rows, chosen by hash | counted in `emerging_truncated` |
| Campaign candidates | `campaign_max_sessions` (1 000 000) per run, by `(-score, start, entity)` | counted in `campaigns_truncated` |
| Campaigns (state) | `campaign_max` (50 000), `campaign_ttl_days` (90); 32 keys, 256 IPs, 20 sample entities/networks, 14 days of per-day HLLs each | oldest `last_seen` dropped; older days folded |
| Extra-source episodes | `idle_gap` per key in the reduce task; `extras_max_events` (100 000) qualifying episodes to the parent | earliest kept, the rest counted |
| Extras profile (state) | 16 /24s per KV actor or Graph actor, 32 children per `(device, parent)`, 1 000 000 keys | oldest dropped |

### 2.7 Event Hub at scale

* **Partition-parallel consumers.** `consume --processes N` starts N consumer processes in the
  same consumer group. With a Blob checkpoint store, the SDK's load balancing hands each process
  a share of the partitions; without one, process k takes partitions `i` with `i % N == k`.
* **Batch receive.** `receive_batch` with `max_batch_size=300`, `max_wait_time=5`,
  `prefetch=600` (flags `--batch`, `--prefetch`). Both count *events*: a diagnostic-settings
  event carries up to 1 MB of records, and the client holds up to prefetch + batch events per
  partition, so the old 1 000 / 3 000 allowed about 4 GB per partition receiver; 300 / 600 caps
  it near 0.9 GB while one batch still holds tens of thousands of records. For single-record
  events (an APIM `log-to-eventhub` policy) raise `--prefetch`. Bodies are decoded with
  `jsonio.loads`.
* **Files per partition.** The sink writes `web-YYYYMMDDTHH-p<partition>.jsonl`, so processes and
  partitions never share a file or a lock, and the batch reader gets many splittable files.
* **Write, then checkpoint, in bulk.** Each partition checkpoints after `checkpoint_events`
  (10 000) events or `checkpoint_seconds` (10 s), whichever comes first, and only after the
  partition's open files have been flushed and fsynced. One fsync per file per checkpoint, not
  per batch. A crash replays at most one checkpoint interval; the duplicates are removed by the
  parser (2.3.3, 2.6).
* **`watch --workers N`** runs the plan of 2.3 as long-lived processes connected by pipes:
  consumers parse and route (MAP), join shards run `Correlator`s, entity shards run
  `StreamingSessionizer`s with `SessionAcc`s; closed aggregates go to the parent, which
  fingerprints and detects each poll. Messages carry marshal-encoded batches of about 1 000 wire
  tuples plus the sender's watermark; each stage's watermark is the minimum over its senders.
  `watch` always writes the sink and checkpoints after it. On start (unless `--no-replay`) it
  replays the sink's records of the last `idle_gap + lateness` seconds of record time, before
  the newest record in the sink (`eventhub.replay`, a time-ordered heap merge of the hourly
  files), so sessions that were open only in memory when the previous run stopped are rebuilt;
  records Event Hub delivers again after the checkpoint are removed by de-duplication (the
  fallback ids survive redaction, 5.2). A session longer than that window is rebuilt from its
  last `idle_gap + lateness` only, and a session that closed inside the window can be reported
  a second time (at-least-once). The SDK calls back from one thread per partition; `consume`
  calls `on_records` under a lock, so the live pipeline is fed one batch at a time.
  `consume` also runs the sink's housekeeping (`--gzip-after-hours`, `--retention-hours`) about
  once a minute; with `--processes N` each process only touches its own partitions' files, and
  a process that dies or fails (a bad credential) stops the others with an error instead of
  leaving the parent waiting.

### 2.8 Benchmark harness

`bench.py` and `webprint bench` measure the pipeline on generated or supplied data:

* **Data.** `webprint synth --scale --records 5_000_000` (section 18.5) writes the large estate at
  well over 200 000 records a second per process, streaming, with `--files` hourly files and
  `--workers` generator processes (each file has its own RNG seeded from `(seed, day, hour,
  part)`, so the output does not depend on `--workers`).
* **Stages.** Records/s (or sessions/s) for: read + loads, parse + redact, route + classify,
  MAP total, JOIN, REDUCE (sessionize + aggregate), FPRINT, EMBED, store build, detect (queries/s),
  clusters, and parse-to-aggregate end to end. Stage timers come from the `Progress` hooks
  (section 17.2) with item counts.
* **Memory.** Peak RSS of the parent (`resource.getrusage(RUSAGE_SELF).ru_maxrss`) and the largest
  child (`RUSAGE_CHILDREN`, read after the pool has been joined, since it covers reaped children
  only), normalised to bytes (KiB on Linux, bytes on macOS); the report gives both and
  `parent + workers x largest child` as the upper bound. Each worker count runs in a fresh
  subprocess so peaks do not carry over between runs.
* **Scaling.** `--workers 1,2,4,8` repeats the run per count, reports speed-up and efficiency, and
  checks the report digests are equal (2.3.7).
* **JSON backend.** Each run is reported with and without orjson (`--json both`).
* **Micro.** `--micro` times the hottest functions in isolation (`parse_record` per category,
  `parse_time`, `template`, `classify`, `ua_family`, `SessionAcc.add`, `token_hash`,
  `embed_one`, one scoring block, `MotifAcc.add`, `Matcher.match`, `archetypes.assign_block`,
  `SpaceSaving.add`, `parse_extra` per source, campaign linking) and the cache hit rates. Each test file that owns a hot
  function has one micro-benchmark, skipped unless `WEBPRINT_BENCH=1`, that prints its
  throughput.
* **Output.** A JSON document (`--json-out FILE`) and a Markdown table (stdout) with the
  machine (CPU model, cores, RAM), OS, Python, numpy and orjson versions, and the exact command.

### 2.9 Targets

To be measured with `webprint bench` and reported, met or not, in `docs/PERFORMANCE.md`, with the
machine and the command used. A missed target is listed as missed with the measured number and
the reason, never rounded up or left out.

| What | Target |
|---|---|
| parse → aggregate (MAP + JOIN + REDUCE), per core | >= 60 000 records/s with orjson; >= 30 000 without |
| MAP alone, per core | >= 80 000 records/s with orjson |
| Scaling of parse → aggregate | >= 3.5x at 4 workers and >= 6x at 8 (near-linear while cores and disk allow) |
| Fingerprint | >= 10 000 sessions/s per core |
| Embed | >= 50 000 sessions/s per core |
| Baseline build, 1 000 000 sessions | <= 5 min at 8 workers |
| Detect, 1 000 000 live sessions against a 1 000 000-session baseline | <= 5 min at 8 workers, peak RSS (parent + children) < 4 GB |
| MAP worker memory | <= 300 MB RSS per worker at default settings |
| Streaming state (`watch`) | <= 2 GB for 500 000 open sessions |
| `synth --scale` | >= 200 000 records/s per generator process |
| `consume` | >= 20 000 records/s per consumer process (redact + write) |
| `SessionAcc.add` with `MotifAcc` | <= 1.15 x the time without it |
| Pattern matching (`Matcher.match`, gated) | >= 50 000 sessions/s per core |
| Archetype assignment and prototype scores | >= 100 000 rows/s per core |
| Archetype fit | <= 60 s for the default sample, one process |
| Campaign linking + kill chain | <= 20 s for 1 000 000 candidates and 100 000 episodes |
| `parse_extra` | >= 100 000 records/s per core (with cheap rejects) |
| Overhead at small scale | the 10-day synthetic estate (about 150k records): baseline + tune + detect under 40 s on one core, pattern layers included |

---

## 3. Package layout and import rules

```
webprint/
  __init__.py     version string and the one-paragraph description
  __main__.py     python -m webprint → cli.main()
  config.py       Config dataclass, reference data (routes, UAs, WAF groups, CIDRs), NetClassifier,
                  subnet_of, is_bogon, ua_family, is_scripted, is_scanner, is_health_probe,
                  EXEC_FIELDS, cache-size constants
  jsonio.py       loads (orjson | json), ORJSON flag, open_any (gzip), split_ranges, iter_lines,
                  iter_array (streamed top-level JSON array), dumps_compact (stdlib only)
  route.py        URL splitting, port stripping, decoding, templating, query keys, id extraction,
                  static / sensitive / secret / login classification, payload markers
  waf.py          WafHit, WafVerdict, parse_rule_name, normalise_action, verdict()
  parser.py       parse_time (cached), records_from_body, iter_records, redact_record, WebRequest,
                  FLAGS, parse_record, wire/unwire, TimeBucketDeduper, read_items, items_from_records
  correlate.py    join_group() (one t: or b: group), Correlator (streaming), correlate() (batch
                  reference): the joins of section 6
  enrich.py       Enricher (optional maxminddb ASN/country), threat-intel matching, net_key()
  sessionize.py   View, views(), group_key(), Session, sessionize() (small batch), Sessionizer
                  (sorted input), StreamingSessionizer; accumulators come from a factory
  aggregate.py    EdgeAcc, SessionAcc, Edge, SessionAgg (schema v1), aggregate(), window helpers,
                  drop_benign_nets, mark_distributed, mark_waf_then_success, projections
  baseline.py     Profile, ProfileStore (compact capped sets, TTL and entity-cap eviction,
                  popularity with a count-min overflow from sketch.py, fronted sites), FirstUse
                  (as-of popularity)
  fingerprint.py  Signal, Fingerprint, BatchStats, fingerprint_agg(), SIGNAL_KINDS, tokens
  vectors.py      sparse-row maths, float32 rounding, numpy-free .npy I/O, NUMPY flag
  embed.py        token_hash (FNV-1a + fmix32), HashingEmbedder (sparse rows, stop-list)
  store.py        Segment, SparseStore: exact cosine over memory-mapped segments, duplicate
                  collapse, blocked scoring, search_with_own, range, upsert, loo, compact, save/load
  sketch.py       SpaceSaving, CountMin, HyperLogLog, KMV, top_k_merge, fixed_sum (section 13.3)
  motifs.py       STAGES, step_symbol, MotifAcc (sequences, gap and interval histograms, retries
                  and variants, stages, ASP.NET counts), timing_shape, motif mining per shard
  patterns.py     Pred, PatternDef, LIBRARY, LIBRARY_VERSION, load_library, PATTERN_FEATURES,
                  PatternView, compile_library, Matcher, PatternMatch
  archetypes.py   Archetype, fit (mini-batch spherical k-means), assign_block, c-TF-IDF labels,
                  population_report (drift / emerging / vanished)
  extras.py       ExtraEvent, parse_extra, redact_extra, verb classification, EpisodeAcc
  campaigns.py    signatures, linking keys, Campaign, link(), kill_chain(), PatternState
  parallel.py     Plan, run_map / run_join / run_reduce / run_fprint (the stages of section 2.3),
                  spill runs, k-way merges, broadcast, Pool helpers, StreamTopology (watch)
  engine.py       AggRun (spilled aggregates) from files or records, State (versioned, atomic),
                  fingerprint_in_order, build_baseline, extend_baseline, detect, tune, LivePipeline
  analyst.py      SYSTEM_PROMPT, CONTEXT, RESPONSE_SCHEMA, heuristic_analysis, ClaudeAnalyst,
                  analyse_all
  catalogue.py    Rule, RULES, SIGNAL_IDS, signal_ids(), coverage_counts(), coverage_markdown()
  graph.py        edge_table(), to_cypher()
  progress.py     Progress, silent(), stderr() (entraprint's, tag WEBPRINT_PROGRESS)
  eventhub.py     JsonlSink, make_client, consume
  synth.py        Writer, the synthetic estate, SCENARIOS, generate(), ScaleWriter, generate_scale()
  bench.py        run_bench(), micro(), peak_rss(), Markdown/JSON results
  cli.py          argparse front end, exit codes
```

**Import rules** (a DAG; nothing imports `cli`; `synth` imports only `config` and `jsonio`):

```
jsonio: imports nothing from the package
config ← route ← waf ← parser (also jsonio) ← enrich, correlate ← sessionize ← aggregate
       ← baseline ← fingerprint
vectors ← embed (also imports fingerprint for the type only) ; vectors ← store
catalogue: imports nothing from the package
progress: imports nothing from the package
sketch: imports nothing from the package (NumPy optional)
config, route, sketch ← motifs ← aggregate        (SessionAcc holds a MotifAcc)
config, parser (parse_time only), route, jsonio ← extras
fingerprint, motifs, store (Segment), embed ← patterns
vectors, store, sketch, embed ← archetypes
patterns, sketch, extras, motifs ← campaigns
graph ← aggregate
parallel ← parser, correlate, enrich, sessionize, aggregate, baseline, fingerprint, embed, progress,
           motifs, patterns, archetypes (assign only), extras
engine ← everything above ; analyst ← catalogue ; eventhub ← config, parser, extras, jsonio
synth ← config, jsonio ; bench ← synth, engine, parallel, progress ; cli ← everything
```

Pool workers import `parallel` and what it imports, never `engine` or `cli`, so a worker process
starts quickly and carries no CLI state.

`config.py` must not import `catalogue.py` (entraprint's `config.py:89` did, which forced an
import order). All modules start with `from __future__ import annotations`, use dataclasses for
configuration and results (and `NamedTuple` / `__slots__` classes for the per-request and
per-session objects of section 2), and keep entraprint's house style: a module docstring that explains *why*, short comments where the
reason is not obvious, no clever metaprogramming.

**Determinism.** Every set that is iterated is sorted first; every sort has a full tie-break
(usually `(ts, id)` or `(start, entity)`); every random choice uses a `random.Random(seed)`
passed in, never the global generator; no wall-clock time enters a fingerprint, a vector, a
report or a state file except where a field says so (`saved_at` in `state.json`). Running the
same command twice on the same input gives byte-identical reports and state, **and so does
running it with a different `--workers`, `--partitions`, `--join-shards`, `--chunk-bytes` or
`--spill-dir`, or with orjson installed or not** (section 2.3.7). A cache or a gate may change
speed, never a result.

---

## 4. Configuration (`config.py`)

### 4.1 Reference data (module constants)

```python
CATEGORY_ALIASES: dict[str, str] = {          # lower-cased record "category" → short category
    "frontdooraccesslog": "afd",              # Std/Premium and classic ("FrontdoorAccessLog")
    "frontdoorwebapplicationfirewalllog": "waf",
    "gatewaylogs": "apim",
    "appservicehttplogs": "app",
    "httplogs": "app",                        # legacy alias [unverified]
}
WEB_CATEGORIES: tuple[str, ...] = ("afd", "waf", "apim", "app")

STATIC_EXT: frozenset[str]    # .js .mjs .css .map .png .jpg .jpeg .gif .svg .webp .ico .woff .woff2
                              # .ttf .eot .otf .mp4 .webm .avif
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
UNUSUAL_METHODS = frozenset({"TRACE", "TRACK", "PROPFIND", "PROPPATCH", "MKCOL", "CONNECT",
                             "DEBUG", "SEARCH", "COPY", "MOVE", "LOCK", "UNLOCK"})

# Sensitive route families: family name → regex on the decoded, lower-cased path.
SENSITIVE_ROUTES: dict[str, str] = {
    "env": r"/\.env(\.[\w-]+)?$",            "git": r"/\.git(/|$)",
    "svn": r"/\.(svn|hg|bzr)(/|$)",          "aws": r"/\.aws(/|$)",
    "ds_store": r"/\.ds_store$",             "wordpress": r"/(wp-(admin|login\.php|content|includes|json)|xmlrpc\.php)",
    "phpmyadmin": r"/(phpmyadmin|pma|myadmin|mysqladmin)(/|$)",
    "actuator": r"/actuator(/|$)",           "server_status": r"/server-(status|info)(/|$)",
    "api_docs": r"/(swagger(-ui)?(/|\.json|$)|api-docs(/|$)|openapi\.(json|ya?ml)$)",
    "admin": r"/(admin|administrator|manager/html|console|_admin)(/|$)",
    "config": r"/(web\.config|appsettings(\.\w+)?\.json|config\.(php|json|ya?ml)|\.htaccess|\.htpasswd)$",
    "cgi": r"/cgi-bin/",                     "phpinfo": r"/(phpinfo|info|test)\.php$",
    "backup": r"\.(bak|old|orig|sql|sql\.gz|zip|tar|tar\.gz|tgz|7z|rar)$",
    "shell": r"/(shell|cmd|c99|r57|wso|webshell)\.(php|aspx?|jsp)$",
    "aspnet_diag": r"/(trace|elmah|glimpse)\.axd$",          # request traces and error logs
    "aspnet_internal": r"/(bin/[^/]+\.dll|app_data(/|$)|app_code(/|$)|app_globalresources(/|$))",
}
SENSITIVE_EXCLUDE = (r"^/\.well-known/",)     # security.txt, acme-challenge: not probing
# Families whose mere *success* is a finding (a 2xx means a secret or internals were served).
SECRET_FAMILIES = frozenset({"env", "git", "svn", "aws", "config", "backup", "phpinfo",
                             "server_status", "shell", "aspnet_diag", "aspnet_internal"})
# Login / token routes: regex on the lower-cased path; APIM operations on operation id.
LOGIN_ROUTES = (r"/(log-?in|sign-?in|logon|auth(enticate)?|session|wp-login\.php)(/|$|\.)",
                r"/(oauth2?/)?token(/|$)", r"/connect/token$", r"/account/(log-?in|sign-?in)")
LOGIN_OPERATIONS = r"(log-?in|sign-?in|token|auth)"
SCRIPT_EXT = frozenset({".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".cgi", ".pl"})

# APIM LastErrorReason values, grouped.
APIM_KEY_ERRORS = frozenset({"SubscriptionKeyNotFound", "SubscriptionKeyInvalid"})
APIM_TOKEN_ERRORS = frozenset({"TokenNotPresent", "TokenSignatureInvalid", "TokenExpired",
                               "TokenInvalid", "TokenAudienceNotAllowed", "TokenIssuerNotAllowed",
                               "ClientCertificateMissing"})
APIM_QUOTA_ERRORS = frozenset({"RateLimitExceeded", "QuotaExceeded"})
HOSTILE_APIM_ERRORS = APIM_KEY_ERRORS | APIM_TOKEN_ERRORS | APIM_QUOTA_ERRORS | {
    "OperationNotFound", "IpAddressBlocked"}
HOSTILE_AFD_ERRORS = frozenset({"InvalidRequest", "RestrictedIP", "ClientGeoBlocked"})
ORIGIN_AFD_ERRORS_PREFIX = "Origin"          # OriginTimeout, OriginConnectionRefused, ...

# User agents. SCRIPTED_UA is entraprint's pattern verbatim; SCANNER_UA is new.
SCRIPTED_UA: re.Pattern                       # python-requests, httpx, aiohttp, curl, wget, go-http-client,
                                              # okhttp, axios, node-fetch, java-http-client, powershell,
                                              # headlesschrome, playwright, puppeteer, ... (entraprint list)
SCANNER_UA: re.Pattern                        # sqlmap, nikto, nuclei, zgrab, masscan, wpscan, gobuster,
                                              # ffuf, dirbuster, feroxbuster, "nmap scripting engine",
                                              # acunetix, nessus, openvas, wfuzz, whatweb, jaeles,
                                              # censysinspect, expanse, xray
GOOD_BOTS = re.compile(r"(googlebot|bingbot|duckduckbot|applebot|yandexbot|baiduspider)", re.I)
# Azure's own probe UAs, matched on the WHOLE trimmed UA (fullmatch): a client that adds one of
# these words to its UA is not a probe. The parser also requires a probe source (section 5.6).
HEALTH_PROBE_UA = re.compile(r"(?:edge health probe|alwayson|healthcheck/[\d.]+|"
                             r"readyforrequest/[\d.]+(?: \([^()]*\))?|"
                             r"azure traffic manager endpoint monitor)", re.I)

DEFAULT_AFD_BACKEND = ("147.243.0.0/16",)    # part of the AzureFrontDoor.Backend service tag;
                                              # load the full, current tag with --afd-backend-file
# Published Googlebot / Bingbot crawler ranges (Config.good_bot_cidrs): a good-bot UA is believed
# only from these, or when the WAF Bot Manager classed the request GoodBots (section 10).
DEFAULT_GOOD_BOT_CIDRS = ("66.249.64.0/19", "157.55.39.0/24", "207.46.13.0/24",
                          "40.77.167.0/24", "2001:4860:4801::/48")
SHARED_SUBSCRIPTIONS = ("unlimited", "master")  # APIM built-in all-access subscriptions

# --- pattern identification (section 13) -------------------------------------------------
# Generic ASP.NET / IIS exploitation indicators (no product- or CVE-specific rule), checked on
# the decoded, lower-cased path and the query keys; each sets an aspnet:<kind> flag (5.3).
ASPNET_KINDS = ("tilde", "axd", "diag", "wsdl", "bin", "viewstate")
ASPNET_INDICATORS: dict[str, str] = {
    "tilde": r"~\d",                                        # IIS 8.3 short-name enumeration
    "axd": r"\.axd$",                                       # WebResource/ScriptResource/Telerik handlers
    "diag": r"/(trace|elmah|glimpse)\.axd$",
    "wsdl": r"\.(asmx|svc)(/js|/jsdebug)?$",
    "bin": r"/(bin|app_data|app_code|app_globalresources|aspnet_client)(/|$)",
}
# "viewstate": one of these query keys, or (set in correlate) a WAF match variable naming one.
VIEWSTATE_KEYS = frozenset({"__viewstate", "__eventvalidation", "__viewstategenerator"})
WSDL_KEYS = frozenset({"wsdl", "disco", "singlewsdl", "xsd"})       # "wsdl" needs one of these
STEP_SYMBOLS: tuple[str, ...] = ("X", "U", "C", "B", "M", "P", "A", "S", "l", "L", "K", "Q", "E",
                                 "N", "D", "W", "I", "R", "F")     # section 13.2, precedence order
STAGES = ("recon", "probe", "exploit", "post")
KILL_CHAIN = ("recon", "probe", "credential_attack", "exploit", "foothold", "privilege",
              "credential_access", "cloud_recon")
HEALTH_ROUTES = r"/(health|healthz|healthcheck|ready|readyz|live|livez|status|ping)(/|$)"
MONITOR_UA = re.compile(r"(uptimerobot|pingdom|statuscake|site24x7|newrelicpinger|"
                        r"datadog synthetics|azure traffic manager|gomezagent|checkly)", re.I)
DEFAULT_AGENT_UAS = ("artex", "norma/", "antifox")   # user threat intel; antifox's UA string is
                                                     #   a guess from the fork's name [unverified]
MOTIF_SHARDS = 16                                    # a format constant, not an execution setting
PERIOD_BASE, PERIOD_RATIO = 0.01, 1.08               # edge interval histogram buckets (13.2)

# --- optional extra sources (section 13.9) -----------------------------------------------
EXTRA_CATEGORY_ALIASES: dict[str, str] = {
    "advancedhunting-deviceprocessevents": "mde_proc",
    "auditevent": "kv",                              # only with /VAULTS/ in resourceId
    "auditlogs": "aad_audit",
    "signinlogs": "aad_signin", "noninteractiveusersigninlogs": "aad_signin",
    "serviceprincipalsigninlogs": "aad_signin", "managedidentitysigninlogs": "aad_signin",
    "microsoftgraphactivitylogs": "graph",
}
EXTRA_CATEGORIES = ("mde_proc", "kv", "aad_audit", "aad_signin", "graph")
WEB_SERVER_PROCS = ("w3wp.exe", "node", "node.exe", "java", "java.exe", "python", "python.exe",
                    "python3", "dotnet", "dotnet.exe", "php-cgi.exe", "httpd", "tomcat*")
SHELL_PROCS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "bash", "sh", "dash"})
BENIGN_CHILDREN = frozenset({"csc.exe", "vbc.exe", "conhost.exe", "werfault.exe"})
KV_READ_OPS = frozenset({"SecretGet", "SecretList", "SecretListVersions", "KeyGet", "KeyList",
                         "KeyDecrypt", "KeyUnwrap", "CertificateGet", "CertificateList"})
APP_CRED_OPS = frozenset({"Add service principal credentials",
                          "Update application – Certificates and secrets management",
                          "Add owner to application", "Add owner to service principal",
                          "Add service principal"})
PRIV_OPS = frozenset({"Add member to role", "Add eligible member to role",
                      "Add app role assignment to service principal",
                      "Add delegated permission grant", "Consent to application"})
```

### 4.2 Helpers

```python
def subnet_of(ip: str, v4: int = 24, v6: int = 64) -> str
    """'198.51.100.23' → '198.51.100.0/24'; IPv6 → /64; unparsable → the input unchanged.
    The /24 case is string slicing at the last dot after a cheap dotted-quad check (no
    ipaddress object); lru_cache(NET_CACHE)."""

def strip_ip_port(ip: str) -> str
    """'1.2.3.4:443' → '1.2.3.4'; '[2001:db8::1]:443' → '2001:db8::1'; 'N/A', '-', '' → ''."""

def is_bogon(ip: str) -> bool
    """Private, loopback, link-local, CGNAT 100.64/10, multicast, reserved, documentation ranges are
    NOT bogons here (synth uses them as public). True only for RFC1918, loopback, link-local,
    100.64/10, 0/8, 240/4, ::1, fc00::/7, fe80::/10."""

class NetClassifier:
    """CIDR membership with a per-IP cache (fortiprint's NetClassifier, renamed methods). IPv4
    networks are kept as (int network, int mask) pairs sorted by prefix length, so a miss is a few
    integer operations; the cache is an LRU of NET_CACHE (262 144) addresses."""
    def __init__(self, cidrs: Iterable[str]) -> None     # bad entries raise ValueError naming the entry
    def contains(self, ip: str) -> bool
    def match(self, ip: str) -> str | None               # the first CIDR (in given order) containing ip

def ua_family(ua: str) -> str
    """Version-free client family. Order: health probe (HEALTH_PROBE_UA on the whole UA) →
    'healthprobe'; SCANNER_UA → the scanner name lower-case ('nuclei'); SCRIPTED_UA → the tool
    lower-case ('python-requests'); GOOD_BOTS → capitalised bot ('Googlebot'), so
    'curl/8 (compatible; Googlebot)' is 'curl'; Mozilla/... → browser by marker (Edge, Opera, Firefox, Chrome,
    Safari, else 'Mozilla'); '' or '-' → 'none'; otherwise the first token before / ( ; or space
    ('ContosoShop/4.12 (iPhone)' → 'ContosoShop'). W3C '+' for space is undone first.
    lru_cache(UA_CACHE = 65 536); the result is interned. The scanner, bot and scripted tests are
    one combined alternation each, with the matched name in a named group."""

def is_scripted(family: str) -> bool        # SCRIPTED_UA matches the family
def is_scanner(family: str) -> bool         # SCANNER_UA matches the family
def is_browser(family: str) -> bool         # family in {"Edge","Chrome","Firefox","Safari","Opera","Mozilla"}
def is_health_probe(ua: str) -> bool        # HEALTH_PROBE_UA.fullmatch on the trimmed UA
def ua_family_not_probe(ua: str) -> str     # the family a probe UA gets when its source is untrusted
def is_agent_ua(ua: str, agent_uas: tuple[str, ...]) -> bool   # case-insensitive substring; lru_cache
                                      #   (pass a tuple: tuple(cfg.agent_uas))
def ua_classes(family: str) -> int    # bit set over browser, scripted, scanner, goodbot, headless,
                                      #   app, monitor, healthprobe, none (section 13.4.2); cached
UA_CLASSES: tuple[str, ...]           # ("browser", "scripted", "scanner", "goodbot", "agent",
UA_CLASS_BIT: dict[str, int]          #   "headless", "app", "monitor", "healthprobe", "none");
                                      #   ua_classes never sets "agent" (a raw-UA match): patterns OR
                                      #   it in from is_agent_ua
def w3c_ua(ua: str) -> str            # W3C '+' -> ' ' when the UA has no real space (App Service)
def web_category(raw: str) -> str     # raw "category" -> afd|waf|apim|app or "" (CATEGORY_ALIASES,
def extra_category(raw: str) -> str   #   EXTRA_CATEGORY_ALIASES; case-insensitive; cached)
SENSITIVE_STEMS: tuple[str, ...]      # literal stems of the dot-free sensitive families (the gate)
```

### 4.3 `Config`

All thresholds live here, with these defaults. `to_dict`/`from_dict` as entraprint (unknown keys
ignored, so old state files load). Lists hold strings (CIDRs, regexes, names), never compiled
objects; modules compile what they need once and cache it on first use (`functools.lru_cache`
keyed on the tuple). A `Config` is cheap to pickle; pool workers rebuild their compiled tables
from it in the initializer.

The **execution settings** (`EXEC_FIELDS`: `workers`, `partitions`, `join_shards`, `chunk_bytes`,
`spill_records`, `merge_fanin`, `spill_dir`, `spill_compress`, `score_block_cells`) change speed
and memory, never results. `to_dict` leaves them out, so they are not saved in the state or the
report; they come from defaults and flags on every run.

```python
@dataclass
class Config:
    # --- sessionization ------------------------------------------------------------------
    idle_gap: float = 1800.0          # seconds without requests that end an entity's session
    max_session: float = 14400.0      # a session older than this is closed and a new one starts
    window: float = 0.0               # analyse only the first N seconds of a session (0 = whole)
    min_events_ip: int = 3            # ip: sessions with fewer requests are dropped (noise)
    min_events: int = 1               # key:, user:, net:, origin: sessions
    entity_mode: str = "ip"           # "ip" | "ip+ua": ip:<addr>|<ua_family> (NAT / CGNAT estates)
    kinds: str = "all"                # "all" or a comma list of ip,key,user,net,origin
    net_view: bool = True             # copy hostile requests into net: sessions
    net_prefix_v4: int = 24           # net: key and cluster key when there is no ASN
    net_prefix_v6: int = 64
    lateness: float = 600.0           # streaming: watermark = newest event time - lateness
    join_ttl: float = 900.0           # how long an AFD request waits for its WAF rows (and vice versa)
    dedup_horizon: float = 1800.0     # streaming de-duplication memory, in event time (section 2.6);
    dedup_bucket: float = 60.0        #   batch de-duplication is exact and needs neither
    dedup_bucket_cap: int = 2_000_000 #   digests per bucket; overflow keeps the record and counts it
    join_buffer_max: int = 1_000_000  # streaming Correlator entries before early release
    max_open_sessions: int = 2_000_000  # streaming sessions before the longest-idle close early
    edge_cap: int = 2048              # edges per session; later new edges merge into "(other)"

    # --- allow-lists and attribution -----------------------------------------------------
    trusted_proxies: list[str] = field(default_factory=list)  # socketIp in these → trust clientIp
    afd_backend: list[str] = field(default_factory=lambda: list(DEFAULT_AFD_BACKEND))
    apim_vips: list[str] = field(default_factory=list)        # APIM public VIPs (App Service CIp)
    allow_cidrs: list[str] = field(default_factory=list)      # monitors, probes: never an ip:/net: entity
    known_scanners: list[str] = field(default_factory=list)   # pentest / ASM ranges: findings suppressed
    threat_ips: list[str] = field(default_factory=list)       # threat-intel IPs or CIDRs
    fronted_sites: list[str] = field(default_factory=list)    # App Service sites that must only be
                                                              #   reached through Front Door / APIM
    apim_behind_afd: bool = False     # APIM callers outside afd_backend are origin-direct
    shared_subscriptions: list[str] = field(default_factory=lambda: list(SHARED_SUBSCRIPTIONS))
    sensitive_routes: list[str] = field(default_factory=list) # extra regexes (family "custom")
    login_routes: list[str] = field(default_factory=list)     # extra regexes
    categories: list[str] = field(default_factory=lambda: list(WEB_CATEGORIES))
    mmdb_asn: str = ""                # GeoLite2-ASN.mmdb path ([geo] extra)
    mmdb_city: str = ""               # GeoLite2-City.mmdb or -Country.mmdb path

    # --- novelty -------------------------------------------------------------------------
    min_history: int = 3              # sessions before novelty is judged for an entity
    warmup_days: float = 2.0          # store-wide rarity is judged only after this much history
    rare_max_entities: int = 1        # a route/UA/JA4 used by <= N *other* entities is rare
    rare_route_min_requests: int = 3  # ...and requested at least this often in the session
    stable_max_networks: int = 8      # novel_network / ip_churn_key only for entities using <= N
    profile_set_cap: int = 512        # per-entity set size; a full set stops novelty for it
    popularity_cap: int = 64          # entities remembered per route/UA/JA4 (saturates = popular)
    profile_ttl_days: float = 30.0    # entities idle this long are evicted from the profiles
    profile_max_entities: int = 5_000_000  # and at most this many, oldest last_seen evicted first
    popularity_keys: int = 1_000_000  # routes/UAs/JA4s tracked exactly; the rest in a count-min sketch
    popular_route_entities: int = 5   # a route used by >= N other entities is popular (beacon rule)

    # --- pace ----------------------------------------------------------------------------
    burst_window: float = 10.0        # seconds
    crawl_routes: int = 20            # distinct non-static routes within burst_window
    crawl_window_routes: int = 100    # ... or within agentic_window (a sustained crawl)
    flood_requests: int = 200         # requests within burst_window
    flood_429_ratio: float = 0.30     # or this share of 429s...
    flood_min_requests: int = 50      #   ...with at least this many requests
    beacon_min: int = 6               # requests on one edge
    beacon_min_iv: float = 5.0        # mean interval at least this (faster is a burst, not a beacon)
    beacon_cv: float = 0.10           # coefficient of variation of intervals at most this
    failure_window: float = 60.0
    failure_burst: int = 10           # 401/403 within failure_window
    volume_factor: float = 5.0        # requests >= factor x the entity's largest baseline session
    volume_min: int = 200             #   ...and at least this many

    # --- structure -----------------------------------------------------------------------
    enum_404_routes: int = 15         # distinct non-static 404 routes
    enum_404_ratio: float = 0.5       # or 404 share with...
    enum_min_requests: int = 20       #   ...at least this many requests
    sensitive_probe_routes: int = 3   # distinct sensitive routes
    host_sweep_hosts: int = 5         # one route on this many hosts
    waf_family_rules: int = 5         # distinct rule ids in one WAF group
    stuffing_min: int = 10            # login attempts
    stuffing_fail_ratio: float = 0.7
    stuffing_small_body: int = 2048   # a 200 to a login POST smaller than this counts as a failure
    key_guess_min: int = 5            # APIM key errors (also token and quota errors)
    key_ip_churn: int = 6             # distinct client /24s for one key:/user: in a session
    id_enum_ids: int = 25             # distinct {id} values on one route template
    large_response_bytes: int = 50_000_000
    large_response_factor: float = 10.0   # or this many times the entity's largest baseline session
    large_upload_bytes: int = 20_000_000
    upload_ratio: float = 10.0        # bytes in >= ratio x bytes out
    backend_error_ratio: float = 0.3  # 5xx / status 0 / origin errors
    backend_error_min: int = 3
    cache_bust_ratio: float = 0.9     # AFD MISS share
    cache_bust_min: int = 50
    cache_bust_qkey_ratio: float = 0.5  # distinct query-key sets / requests
    xff_rotate: int = 3               # distinct spoofed clientIps behind one socketIp
    distributed_networks: int = 6     # thin hostile networks on one target within the window
    distributed_max_targets: int = 3  # a thin net: session touches at most this many targets
    distributed_window: float = 86400.0
    waf_success_window: float = 3600.0  # blocked, then the same route succeeds elsewhere (COR-003)
    fronted_share: float = 0.95       # a site is fronted when this share of its baseline traffic
    fronted_min_requests: int = 50    #   (at least this many requests) came via Front Door / APIM

    # --- detection -----------------------------------------------------------------------
    outlier_threshold: float = 0.90   # NN cosine below this → OUTLIER (re-run `tune`)
    cluster_threshold: float = 0.97   # live-live similarity at or above this links two sessions
    cluster_min_entities: int = 3     # distinct cluster keys (/24, /64, key, user) in a cluster
    cluster_require_signals: bool = True  # every member carries a severity >= 2 signal
    cluster_max_nn: float = 0.98      # ...and has no near-exact baseline match
    stop_df: float = 0.5              # tokens in more than this share of baseline sessions are
    stop_min_sessions: int = 200      #   stopped (learned once, at build, with >= this many sessions)
    tune_max_queries: int = 5000      # sampled leave-one-out queries in `tune`
    seed: int = 7                     # tune sampling seed
    cluster_max_candidates: int = 200_000  # eligible sessions searched for clusters (section 2.5)
    report_max_anomalies: int = 20_000     # anomalies kept in a report, highest heuristic risk first
    segment_rows: int = 262_144       # rows per store segment
    max_segments: int = 16            # compact when there are more segments than this

    # --- pattern identification (section 13) --------------------------------------------
    patterns: str = "library,motifs,archetypes,campaigns,extras"   # layers to run ("" = none)
    pattern_file: str = ""            # JSON list of PatternDef dicts that add to or override LIBRARY
    pattern_top_k: int = 3            # matches kept per session
    pattern_min_score: float = 0.5
    pattern_flag_score: float = 0.8  # attack match at/above this with high confidence → PATTERN
    flag_campaigns: bool = True       # sessions of multi-day / multi-network campaigns → CAMPAIGN
    proto_min_members: int = 20       # baseline matches (rule >= 0.8) needed to learn a prototype
    motif_n: int = 3                  # class-motif length
    route_motif_n: int = 2
    motif_session_cap: int = 32       # Space-Saving counters per session and motif kind
    motif_top_k: int = 8
    motif_capacity: int = 65_536      # Space-Saving counters for a run, over MOTIF_SHARDS
    motif_shared_entities: int = 5    # cluster keys sharing a motif before it is "shared"
    motif_rare_max: int = 2           # baseline count at most this → rare
    motif_common_share: float = 0.01  # baseline share above this → common-motif stop set
    period_min_share: float = 0.6     # timing shape "periodic"
    period_max_jitter: float = 0.15   #   jitter / period at most this
    stage_slack: float = 60.0
    stage_window: float = 3600.0
    agentic_window: float = 300.0     # routes_window
    agentic_routes: int = 100
    agentic_think_s: float = 1.0
    agentic_static_max: float = 0.05
    agent_uas: list[str] = field(default_factory=lambda: list(DEFAULT_AGENT_UAS))
    mutation_variants: int = 4
    mutation_retries: int = 3
    mutation_min_routes: int = 2
    aspnet_min_routes: int = 3
    tilde_min: int = 5
    archetype_k: int = 48
    archetype_sample: int = 200_000
    archetype_init: int = 20_000
    archetype_iters: int = 100        # mini-batches
    archetype_batch: int = 4096
    archetype_min_sim: float = 0.5    # below → unassigned
    archetype_merge_sim: float = 0.95
    emerging_link: float = 0.9
    emerging_min_entities: int = 5    # distinct cluster keys
    emerging_max_base_days: int = 1
    emerging_weak_sim: float = 0.6    # assigned below this similarity: also a residual row
    emerging_residual_max: int = 200_000
    drift_z: float = 4.0
    drift_min_sessions: int = 20
    vanished_min_days: int = 5
    vanished_min_sessions: int = 20
    campaign_min_score: float = 0.6
    campaign_min_keys: int = 2        # cluster keys for a new campaign (or 2 days, or one high match)
    campaign_max: int = 50_000
    campaign_ttl_days: float = 90.0
    campaign_ips: int = 256
    campaign_day_detail: int = 14
    campaign_max_sessions: int = 1_000_000

    # --- extra sources and kill chain (section 13.9) ------------------------------------
    extra_categories: list[str] = field(default_factory=lambda: list(EXTRA_CATEGORIES))
    killchain_window: float = 10800.0 # the intel's "under three hours"
    killchain_lead: float = 600.0
    killchain_slack: float = 600.0
    killchain_min_stages: int = 4
    device_map: dict[str, str] = field(default_factory=dict)        # Defender DeviceName → site/host
    site_identities: dict[str, list[str]] = field(default_factory=dict)  # site/host → MI / app ids
    web_server_procs: list[str] = field(default_factory=lambda: list(WEB_SERVER_PROCS))
    proc_window: float = 300.0
    proc_velocity: int = 10
    kv_window: float = 300.0
    kv_burst: int = 20
    kv_distinct: int = 10
    signin_window: float = 300.0
    signin_fail_burst: int = 20
    graph_burst_ops: int = 50
    extras_max_events: int = 100_000
    extras_hash_names: bool = False   # hash Key Vault object names before they are kept

    # --- asset engagement (section 27) ---------------------------------------------------
    assets_enabled: bool = True       # report.assets; False → null and no cells kept

    # --- execution (EXEC_FIELDS: never saved, never change a result) -------------------
    workers: int = 0                  # 0 → os.cpu_count(); 1 → in-process, no pool
    partitions: int = 64              # entity partitions (section 2.3.2)
    join_shards: int = 64             # join shards
    chunk_bytes: int = 64 << 20       # input byte range per MAP task, cut at line boundaries
    spill_records: int = 200_000      # wire tuples buffered per task (per destination and in all)
    merge_fanin: int = 256            # runs merged at once; more runs → an intermediate merge
    spill_dir: str = ""               # "" → a fresh private temp directory, removed afterwards
    spill_compress: bool = False      # zlib level 1 on spill frames (less disk, more CPU)
    score_block_cells: int = 1 << 23  # query block x segment rows per bincount (section 2.5)

    def to_dict(self) -> dict               # without EXEC_FIELDS
    @classmethod
    def from_dict(cls, d: dict) -> "Config"
    def wants(self, kind: str) -> bool      # kinds filter
    def layer(self, name: str) -> bool      # a pattern layer is on (`patterns` list)
    def n_workers(self) -> int              # workers, with 0 resolved to os.cpu_count()
```

**Three levels of trust** (section 29.1): `allow_cidrs` means *don't analyse* (no `ip:`/`net:`
entity), `known_scanners` means *analyse but cap the score*, and the IP allow-list (`--allowlist`,
not part of `Config`) means *analyse, keep the score, hide the findings with a reason and an
expiry*. They are independent; `webprint allowlist check --config` warns about overlaps.

---

## 5. Parsing (`parser.py`, `route.py`, `waf.py`)

### 5.1 Bodies and files (`parser.py`)

```python
def parse_time(s: str | None) -> float | None
    """entraprint's semantics (ISO-8601 with up to 7 fractional digits, Z or offset; naive = UTC)
    without per-record datetime work: the 'YYYY-mm-ddTHH:MM:SS' prefix is looked up in a dict of
    epoch seconds (8 192 entries, cleared when full), a miss is computed with a days-from-civil
    formula, then (epoch * 1_000_000 + micros - offset_s * 1_000_000) / 1_000_000. Bit-identical
    to datetime.fromisoformat(...).timestamp() (section 2.4). Anything the fast path does not
    recognise goes to the datetime path, so odd inputs still parse."""

def records_from_body(body: str | bytes | dict | list, stats: Counter | None = None) -> list[dict]
    """One Event Hub message body → its records. Accepts {"records": [...]}, {"value": [...]},
    a bare JSON array (the user's sample), a single record object, and NDJSON (one JSON value per
    line, used when loads fails with extra data). Non-dict items dropped; NDJSON lines that do not
    parse are counted in stats['bad_json']; ValueError when nothing parses. Uses jsonio.loads on
    bytes; a body is at most 1 MB (the Event Hub message limit), so one body is one list."""

def iter_records(paths: Iterable[str | Path], stats: Counter | None = None) -> Iterator[dict]
    """.json → by jsonio.json_kind: a top-level array is streamed element by element with
    jsonio.iter_array (never loaded whole); NDJSON (PT1H.json) is read line by line; anything
    else is one body. A leading UTF-8 byte-order mark is skipped everywhere; .jsonl / .ndjson / anything else → one body per
    line; .gz on either is decompressed while streaming. Directories are expanded to their
    *.json*, *.jsonl* files, sorted by name. The single-process convenience over the chunks below."""

def iter_chunk(chunk: Chunk, stats: Counter | None = None) -> Iterator[tuple[int, int, dict]]
    """(line_no, item_no, record) for one MAP chunk (section 2.3.1); for a whole-file .json chunk
    of an array line_no is the array element number; a byte range of a .json file (NDJSON only)
    is read like a .jsonl range. Bodies that do not parse: stats['bad_json']."""

def expand_paths(paths: Iterable[str | Path]) -> list[Path]   # directories -> sorted *.json*/*.ndjson
```

`jsonio.py` (imports nothing from the package):

```python
ORJSON: bool                                  # orjson importable and WEBPRINT_NO_ORJSON != "1"
def loads(b: bytes | str) -> Any              # orjson.loads, falling back to json.loads on its
                                              #   errors; json.loads when ORJSON is False; a
                                              #   leading BOM is skipped; nesting too deep for
                                              #   json raises ValueError (not RecursionError)
def json_kind(path) -> str                    # 'array' | 'lines' (NDJSON) | 'whole', by the first
                                              #   non-blank bytes (BOM skipped)
def dumps_compact(obj) -> str                 # json.dumps(sort_keys=True, separators=(",", ":"),
                                              #   ensure_ascii=False): byte-stable on any install
def open_any(path, mode="rb")                 # gzip by suffix, 1 MiB buffered
@dataclass(frozen=True)
class Chunk:
    no: int; path: str; start: int; end: int  # end = -1: to end of file (gz, json, small files)
def split_ranges(paths: Sequence[Path], chunk_bytes: int) -> list[Chunk]
def iter_lines(chunk: Chunk) -> Iterator[bytes]   # line-boundary rule of section 2.3.1
def iter_array(fp, block: int = 1 << 20) -> Iterator[bytes]
    """Raw bytes of each element of a top-level JSON array, found by a regex scanner that skips
    strings in one C-level match; memory is one element plus one block."""
```

### 5.2 Redaction

Secrets and personal data are removed **at parse time** and by the consumer before anything is
written (section 17.3). Nothing below ever reaches a WebRequest, a state file, a report or the
LLM:

* App Service `Cookie`; APIM `RequestBody`, `ResponseBody`, `BackendRequestBody`,
  `BackendResponseBody`, `TraceRecords`, `Errors[].message`; every request or response header
  except `User-Agent`, `X-Forwarded-For`, `X-Azure-Ref`, `Referer` (and `Referer` keeps its host
  only). `Ocp-Apim-Subscription-Key` and `Authorization` are always dropped.
* Query **values**. Only sorted query **keys** survive (`route.query_keys`).
* Path segments that look like an email, a base64 blob, a signed token (`{jwt}`) or a hex token
  longer than 32 characters (`{token}`) are replaced by the route template; only `{id}`,
  `{guid}` and `{hex}` values are kept, and only as the bounded sample used for BOLA (section
  5.4). Control characters are removed from decoded paths.
* WAF `matchVariableValue`: replaced by `"***"` when the variable name matches
  `(?i)(pass|pwd|secret|token|key|auth|session|cookie|sig|credential|otp|pin|code|state|nonce|
  email|mail|user(?!-?agent)|login|phone|ssn|card)` or the variable is `CookieValue`,
  `RequestCookieNames`, `RequestBody`, `InitialBodyContents`. A whole URI or query string
  (`RequestUri`, `QueryString`, ...) is redacted like the record's `requestUri` (keys kept,
  values gone). Any other value is reduced to the fixed exemplar of each attack marker it
  carries (`' or `, `../`, `<script`, ...), else to its shape (letters → `a`, digits → `9`),
  at most 64 characters, control characters (C0 and C1) stripped. The value itself is never
  stored.
* Fallback request ids (no `trackingReference` / `correlationId`) hash a digest of the raw query
  among other fields; `redact_record` stores that digest (`webprintQueryDigest`) so the id of a
  redacted record equals the id of the raw one.
* APIM `LastErrorMessage` (it can echo input).

```python
def redact_record(rec: dict) -> dict
    """A copy of a raw diagnostic record with the fields above removed or masked, *in the same
    shape*, so the parser still reads it. Used by eventhub.JsonlSink. Pure; never raises.
    Built by keeping allow-listed keys (resolved once per key shape), not by deep-copying and
    deleting; a record with nothing to redact costs one shape lookup and a shallow copy."""
```

`parse_record` applies the same rules while it reads, so the parser never builds a redacted
copy of its own: the fields above are simply never read into a `WebRequest`.

### 5.3 `WebRequest`

One normalised request. A `typing.NamedTuple` (section 2.2): as small as a tuple, attribute
access in C, cheap to create, and convertible to a marshal-able plain tuple by `wire()`. All
fields after `category`/`ts` default so the category normalisers fill what they have; the
normaliser collects values in locals and builds the tuple once (no `_replace` chains). Copies
for views and join results are made with `_replace`. Repeated strings are interned
(section 2.4).

```python
class WebRequest(NamedTuple):
    id: str                         # de-duplication key, stable (see 5.6)
    category: str                   # "afd" | "apim" | "app" | "waf" (synthetic: WAF rows, no access row)
    ts: float                       # epoch seconds UTC (record "time")
    resource: str = ""              # lower-case last segment of resourceId: profile, APIM service or site
    host: str = ""                  # lower-case Host, port stripped
    method: str = ""                # upper-case; "-" when unknown (WAF-only)
    path: str = ""                  # decoded once, query removed, "//" collapsed
    route: str = ""                 # template ("/orders/{id}") or "api:<apiId>/<operationId>" for APIM
    query_keys: tuple[str, ...] = ()# sorted, unique, lower-case, <= 16 keys of <= 32 chars
    ids: tuple[str, ...] = ()       # concrete {id}/{guid}/{hex} values from the path, <= 4
    status: int = 0                 # HTTP status; 0 = none (origin timeout, AFD "0", missing)
    sub_status: str = ""            # App Service ScSubStatus ("14") when not "0"
    error: str = ""                 # AFD errorInfo (not NoError), APIM LastErrorReason, App Service
                                    #   Result when it is not Success-like
    error_source: str = ""          # APIM LastErrorSource
    backend_status: int | None = None  # APIM BackendResponseCode; 0 = never reached the backend
    bytes_in: int = 0               # AFD requestBytes, APIM RequestSize, App Service CsBytes
    bytes_out: int = 0              # AFD responseBytes, APIM ResponseSize, App Service ScBytes
    latency_ms: float = 0.0         # AFD timeTaken (seconds string) x 1000, APIM durationMs /
                                    #   TotalTime, App Service TimeTaken (ms)
    ua: str = ""                    # User-Agent, W3C '+' decoded, <= 512 chars
    ua_family: str = "none"         # config.ua_family(ua)
    client_ip: str = ""             # AFD clientIp / WAF clientIP (spoofable, from XFF); APIM
                                    #   callerIpAddress; App Service CIp. Ports stripped.
    socket_ip: str = ""             # AFD socketIp / WAF socketIP (trustworthy); "" elsewhere
    xff: str = ""                   # first hop of a logged X-Forwarded-For (APIM headers)
    tracking_ref: str = ""          # AFD/WAF trackingReference; APIM: the logged X-Azure-Ref
                                    #   header (= the AFD trackingReference; join 2's key)
    ref: str = ""                   # the request this one joined to: APIM/App Service → AFD
                                    #   trackingReference; App Service → APIM id (section 6)
    corr: str = ""                  # "" | "exact" | "strong" | "weak": confidence of `ref`
    origin_forwarded: bool = False  # AFD sent it to an origin (originUrl / backendHostname set)
    origin_status: int | None = None  # App Service status joined back onto the AFD / APIM request
    cache: str = ""                 # AFD cacheStatus upper-case; APIM Cache ("hit"/"miss"/"none")
    http_version: str = ""          # "1.0" | "1.1" | "2.0" | "3"
    tls: str = ""                   # "1.0" | "1.1" | "1.2" | "1.3" | "" (plain or unknown)
    ja4: str = ""                   # AFD sslJA4 / SslJA4 when present
    sni: str = ""                   # lower-case
    result: str = ""                # AFD "result" (e.g. SSLMismatchedSNI)
    pop: str = ""
    referer_host: str = ""
    api: str = ""                   # APIM ApiId
    operation: str = ""             # APIM OperationId
    subscription: str = ""          # APIM ApimSubscriptionId (a name, never the key)
    product: str = ""
    user: str = ""                  # APIM UserId; App Service CsUsername unless "-" / ""
    backend_host: str = ""          # AFD originName / backendHostname, APIM BackendUrl host; no port
    backend_path: str = ""          # path of AFD originUrl / APIM BackendUrl (for joins only)
    computer: str = ""              # App Service ComputerName
    waf: WafVerdict | None = None   # attached by correlate (AFD and synthetic WAF requests)
    flags: int = 0                  # bitmask over FLAGS (below)
    sensitive: str = ""             # SENSITIVE_ROUTES family (or "custom"), "" if none
    asn: int = 0                    # enrich.py (0 = unknown)
    country: str = ""               # enrich.py ISO-2
    threat: str = ""                # enrich.py: the threat-intel entry that matched
    resource_id: str = ""           # the whole resourceId, lower-cased, <= 512 (else its last segment); 25.5

    # derived, not stored
    @property
    def status_class(self) -> str   # "2xx".."5xx", "0" for status 0
    @property
    def ok(self) -> bool            # 200 <= status < 400 and not (waf and waf.blocked)
    @property
    def static(self) -> bool        # the static bit
    def has(self, flag: str) -> bool        # FLAG_BIT[flag] & self.flags
    def flag_names(self) -> tuple[str, ...] # sorted names, plus "sensitive:<family>" (display, tests)
    @property
    def hostile(self) -> bool       # the hostile bit (section 7.3)
    @property
    def best_ip(self) -> str        # socket_ip or xff or client_ip (first non-empty)
```

**Flags** (the complete vocabulary; tests assert no other value appears). `FLAGS` is the ordered
tuple of names below with the six `payload:<kind>` and six `aspnet:<kind>` names expanded; `FLAG_BIT[name] = 1 << index`.
`sensitive:<family>` is not a bit: the family is the `sensitive` field (one per request: the
family of the leftmost match, ties in table order), and `flag_names()` shows it as before.

| Flag | Set by | Meaning |
|---|---|---|
| `static` | parser (route) | path extension in `STATIC_EXT` |
| `sensitive:<family>` | parser (route) | path matches a `SENSITIVE_ROUTES` family |
| `secret` | parser (route) | the sensitive family is in `SECRET_FAMILIES` |
| `login` | parser (route) | login route or APIM login operation |
| `write` | parser | method in `WRITE_METHODS` |
| `script` | parser (route) | the last path segment has an extension in `SCRIPT_EXT` |
| `double_encoded` | parser (route) | `%25` (or another `%xx`) still present after one decode |
| `payload:<kind>` | parser (route) | URI attack marker: `traversal`, `sqli`, `xss`, `jndi`, `cmd`, `ssrf` |
| `aspnet:<kind>` | parser (route); `viewstate` also correlate | generic ASP.NET/IIS indicator (`ASPNET_KINDS`, section 4.1): `tilde` (a `~<digit>` short-name segment), `axd` (an `.axd` handler), `diag` (`trace.axd`, `elmah.axd`, `glimpse.axd`), `wsdl` (`.asmx`/`.svc` with a `WSDL_KEYS` query key), `bin` (`/bin/`, `/App_Data/`, `/App_Code/`, ...), `viewstate` (a `VIEWSTATE_KEYS` query key, or a WAF match variable naming one, attached in correlate) |
| `health_probe` | parser | health-probe UA; the parser drops such records early (counted), so the bit is only seen when parse_record is called with keep=True (tests); no CLI command sets it |
| `edge_shield` | parser | classic AFD `isReceivedFromClient=false`: dropped by the parser |
| `waf_only` | correlate | synthetic request built from WAF rows with no access row |
| `via_afd` | correlate | App Service or APIM request whose client IP is in `afd_backend` |
| `via_apim` | correlate | App Service request whose CIp is in `apim_vips` |
| `direct` | correlate | App Service (or APIM when `apim_behind_afd`) reached without the front tier |
| `xff_spoof` | correlate | AFD `clientIp != socketIp`, socket not a trusted proxy |
| `hostile` | correlate | section 7.3, set once the WAF verdict is attached |
| `sni_mismatch` | parser | AFD `sni` set and different from the host, or `result=SSLMismatchedSNI` |
| `allow` | parser | client in `allow_cidrs`: AFD/WAF rows are rejected at parse time (they could only feed `ip:`/`net:` views); App Service and APIM rows keep the bit and feed `origin:`/`key:`/`user:` views only |
| `known_scanner` | correlate (`premark`, map time) | client (`socket_ip`, else `xff`, else `client_ip`) in `known_scanners` |

### 5.4 Routes (`route.py`)

```python
MAX_SEGMENTS = 12; MAX_ROUTE_LEN = 200; MAX_IDS = 4
ROUTE_CACHE = 131_072; SEGMENT_CACHE = 65_536          # lru_cache sizes (section 2.4)

def strip_port(host: str) -> str                         # lower-case, ":443" / ":80" / any port removed
def split_url(url: str) -> tuple[str, str, str]          # (host, raw path, raw query); accepts
                                                          #   absolute URLs, "/path?q", "N/A" → ("", "", "")
def normalise_path(raw: str) -> tuple[str, bool]         # (decoded once, "//" collapsed, "" → "/",
                                                          #   double_encoded)
def template(path: str) -> tuple[str, tuple[str, ...]]   # (lower-case route, kept id values)
def query_keys(query: str) -> tuple[str, ...]
def classify(method: str, path: str, query: str, cfg: Config | None = None, *,
             operation: str = "", qkeys: tuple[str, ...] | None = None,
             gate: bool = True) -> tuple[int, str]
    # (flag bits: static, secret, login, write, script, double_encoded, payload:<kind>,
    #  aspnet:<kind>; sensitive family or ""). Combined alternations behind cheap gates
    #  (section 2.4); the path-only part is cached, the payload part runs on the gate only. The
    #  ASP.NET gate is a '~' in the path, or a last segment ending in .axd/.asmx/.svc, or a
    #  first segment in {bin, app_data, app_code, app_globalresources, aspnet_client}, or a
    #  query key starting with '__' (implemented as the C-level VIEWSTATE_KEYS.isdisjoint test,
    #  which needs no gate). `qkeys` passes query_keys(query) when the caller has it; an APIM
    #  `operation` that looks like a login sets login; `gate=False` runs every regex (tests).
    #  `wsdl` is kept for an .asmx/.svc path with a WSDL_KEYS query key, or with the /js or
    #  /jsdebug proxy suffix (script-proxy discovery on its own).
def api_route(api: str, operation: str) -> str           # "api:orders/get-order"; "" if no api
```

`template` is cached on the whole path and, below that, on each segment (`_segment`), so a path
with a fresh id costs one regex test on the id segment only. Templating replaces **whole path
segments** only, tested in this order:

| Placeholder | Rule (on the original segment) | Value kept for BOLA |
|---|---|---|
| `{guid}` | 8-4-4-4-12 hex | yes |
| `{email}` | contains `@` and a dot after it | no |
| `{date}` | `YYYY-MM-DD` or 8 digits starting 19/20 | no |
| `{id}` | all digits (any length), or a single leading letter and at least three digits (`u123`; `v1`, `v2`, `v10` are API versions and stay) | yes |
| `{hex}` | 16 to 32 hex characters | yes |
| `{token}` | more than 32 hex characters (reset / confirm links) | no |
| `{jwt}` | three base64url parts separated by dots, ≥30 characters | no |
| `{b64}` | ≥20 characters of `[A-Za-z0-9_\-+/=]`, with at least one digit and one letter, no dot | no |

A segment with a dot (a file name) is never templated, except a signed token (`{jwt}`). Then the route is lower-cased; segments
past `MAX_SEGMENTS` collapse to `/…`; the route is cut at `MAX_ROUTE_LEN`. For APIM requests
with an `ApiId`, `route = api_route(...)` but `ids` still come from the `Url` path, so BOLA works
on APIM too. Payload markers (on the decoded path and the raw query, case-insensitive):
`traversal` (`../`, `..\`, `%2e%2e`, `..%2f`, `..%5c`, `etc/passwd`, `win.ini`, `boot.ini`), `sqli` (`' or `, `union select`,
`sleep(`, `benchmark(`, `--` after a quote), `xss` (`<script`, `javascript:`, `onerror=`),
`jndi` (`$` followed by `{jndi:`), `cmd` (query key `cmd`/`exec`/`c` together with a script path, or `;`/`|`
followed by `id`, `whoami`, `cat `), `ssrf` (`169.254.169.254`, `metadata.google`). The path
and query are percent-decoded again until stable (`MAX_DECODE` = 3 rounds) and SQL comments
used as whitespace (`/**/`) are read as spaces, so a marker encoded twice (`..%252f`, `%2527`)
is still found; it is flagged `double_encoded` as well when `%25` is present.

### 5.5 WAF rows (`waf.py`)

Both are `NamedTuple`s, like `WebRequest`.

```python
class WafHit(NamedTuple):
    id: str                    # dedup key: trackingReference|ruleName|action
    ts: float
    tracking_ref: str
    resource: str              # profile name
    policy: str
    mode: str                  # "prevention" | "detection" | ""
    rule: str                  # raw ruleName
    ruleset: str               # "DRS" | "BotManager" | "Custom"
    version: str               # "2.1", "1.0", "" for custom
    group: str                 # "SQLI", "XSS", "LFI", "RFI", "RCE", "PHP", "NODEJS", "JAVA",
                               # "PROTOCOL-ENFORCEMENT", "PROTOCOL-ATTACK", "SCANNER-DETECTION",
                               # "METHOD-ENFORCEMENT", "MS-ThreatIntel-WebShells", ...,
                               # "BLOCKING", "BadBots", "GoodBots", "UnknownBots", "custom"
    rule_id: str               # "942100", "Bot100200", or the custom rule's name
    action: str                # normalised (below)
    host: str
    path: str                  # decoded, no query
    query_keys: tuple[str, ...]
    client_ip: str
    socket_ip: str
    match_vars: tuple[str, ...]    # matchVariableName, <= 8
    match_values: tuple[str, ...]  # redacted (5.2), aligned with match_vars

class WafVerdict(NamedTuple):
    rules: tuple[str, ...]     # rule ids, sorted unique
    groups: tuple[str, ...]    # groups, sorted unique
    actions: tuple[str, ...]   # normalised actions, sorted unique
    final_action: str          # by precedence: block > jschallengeblock > redirect > jschallengeissued
                               #   > jschallenge > anomalyscoring > log > jschallengepass > allow
    mode: str                  # "prevention" wins over "detection" if rows disagree
    blocked: bool              # a block row exists AND mode == "prevention"
    matched: bool              # an attack row: a DRS or BadBots row whose action is not allow/
                               #   jschallengepass/jschallengevalid, or any other row (custom,
                               #   UnknownBots) that acted (block, redirect, challenge). GoodBots,
                               #   UnknownBots and custom rows with Log / AnomalyScoring only
                               #   classify (bot class, custom list), never match
    bot: str                   # "bad" | "unknown" | "good" | "" (worst seen)
    challenge: str             # "issued" | "pass" | "block" | ""
    custom: tuple[str, ...]    # names of custom rules that fired (rate-limit rules show here)
    match_vars: tuple[str, ...]# union, sorted, <= 8

def parse_rule_name(name: str) -> tuple[str, str, str, str]      # lru_cache(4096), interned
    """'Microsoft_DefaultRuleSet-2.1-SQLI-942100' → ('DRS', '2.1', 'SQLI', '942100');
    'DefaultRuleSet-1.0-SQLI-942100' → ('DRS', '1.0', ...); group names may contain hyphens
    ('MS-ThreatIntel-WebShells', 'PROTOCOL-ENFORCEMENT'): the id is the last part, the version
    the first numeric part. 'Microsoft_BotManagerRuleSet-1.1-BadBots-Bot100200' → ('BotManager',
    '1.1', 'BadBots', 'Bot100200'). Anything else → ('Custom', '', 'custom', name)."""

def normalise_action(a: str) -> str
    """Lower-case, spaces removed; 'logandscore' → 'anomalyscoring'; 'js challenge' →
    'jschallenge'; 'jschallengeissued' etc. kept."""

def verdict(hits: Sequence[WafHit]) -> WafVerdict      # hits of one trackingReference
def bot_class(group: str) -> str                        # BadBots → "bad", ... ; else ""
ATTACK_GROUPS: frozenset[str]   # every DRS group except BLOCKING and METHOD-ENFORCEMENT
```

### 5.6 Records → items

```python
Item = WebRequest | WafHit | ExtraEvent

def parse_record(rec: dict, cfg: Config, stats: Counter | None = None, *,
                 keep: bool = False) -> Item | None
    """One diagnostic record. Category via CATEGORY_ALIASES (case-insensitive), skipped unless in
    cfg.categories. `properties` may be a dict, a JSON string, or missing (flat record: the top
    level is used). Keys are read case-insensitively, properties winning over the top level
    (so the native APIM shape's top-level callerIpAddress / correlationId / durationMs /
    isRequestSuccess / lastError are found next to the Log Analytics shape's CallerIpAddress /
    CorrelationId / TotalTime / LastErrorReason). The case-insensitive read uses a key-shape
    map: _shape(tuple(top keys), tuple(property keys)) → {canonical field: (where, actual key)},
    lru_cache(1024), so no lower-cased copy of the record is built. Log Analytics exports are
    read too: TimeGenerated stands for time and _ResourceId for resourceId (a real time /
    resourceId wins), the category falls back to the Type column (ApiManagementGatewayLogs,
    AppServiceHTTPLogs; AzureDiagnostics rows carry Category), and AzureDiagnostics column
    suffixes (_s, _d, _b, _g) are stripped. Numbers are coerced with
    num(): '-', '', 'N/A', None → missing.
    Records of an extra category (EXTRA_CATEGORY_ALIASES, enabled in cfg.extra_categories) are
    handed to extras.parse_extra and come back as an ExtraEvent (section 13.9).
    Returns None (and counts why in stats) for, in this order (cheapest first, section 2.4):
    other categories, AFD classic shield copies (isReceivedFromClient == false), health-probe
    UAs from a probe source (a private / loopback address, afd_backend or trusted_proxies; a
    probe UA from anywhere else is kept as an ordinary request, counted health_probe_untrusted),
    AFD/WAF rows from allow_cidrs clients (tested on socketIp, which a client cannot
    forge, else clientIp), unparsable time, and records with neither host nor URL.
    keep=True (tests; no CLI command sets it) returns shield copies and health probes with
    their edge_shield / health_probe bit instead of dropping them (still counted)."""

def wire(item: Item) -> tuple          # plain tuple, nested verdict too; marshal-able
def unwire(t: tuple) -> Item           # the category field tells WebRequest from WafHit; a
                                       #   leading "x" tag marks an ExtraEvent

class TimeBucketDeduper:
    """Streaming de-duplication (section 2.6). A redelivered record carries its original `time`,
    so duplicates fall in the same time bucket: buckets of `bucket` seconds of record time hold
    8-byte blake2b digests of item ids; advance(watermark) drops buckets older than
    watermark - horizon. A bucket at `bucket_cap` stops remembering (the record is kept and
    stats['dedup_overflow'] counts it), so the deduper can let a duplicate through but never
    drops a new record. Batch runs do not use it: there duplicates are adjacent after the sort
    and are removed exactly (section 2.3.3)."""
    def __init__(self, horizon: float, bucket: float, bucket_cap: int,
                 stats: Counter | None = None) -> None   # dedup_overflow is counted here
    def seen(self, ts: float, key: str) -> bool
    def advance(self, watermark: float) -> None

def items_from_records(records: Iterable[dict], cfg: Config,
                       stats: Counter | None = None) -> Iterator[Item]
    # parse + de-duplicate (TimeBucketDeduper with the watermark of the records seen); used by
    # the streaming path and small inputs
def read_items(paths: Iterable[str | Path], cfg: Config,
               stats: Counter | None = None) -> Iterator[Item]
```

**De-duplication keys** (`WebRequest.id` / `WafHit.id`):

| Category | Key |
|---|---|
| AFD access | `afd|<trackingReference>` (fallback: sha1 of time, clientIp, host, path, query keys, status) |
| WAF | `waf|<trackingReference>|<ruleName>|<action>` |
| APIM | `apim|<correlationId>`, else `apim|` + sha1 of (time, Url host, path, query keys, Method, ApimSubscriptionId, ResponseCode, TotalTime or durationMs) |
| App Service | `app|` + sha1 of (time, CIp, CsUriStem path, CsUriQuery keys, ScStatus, ComputerName, TimeTaken) |
| WAF without trackingReference | `waf|` + sha1 of (time, clientIP, host, path, ruleName, action) |

The sha1 is over `"\x1f".join(str(v) for v in fields)`, hex, first 20 characters. A URL enters
a key in its redacted form (the path after `route.redacted_path`, the query as its sorted keys
joined by `,`), so a record keeps its id through `redact_record` (a sink copy and a raw copy of
one request de-duplicate) and no query value is ever hashed.

**Stats keys** (a `Counter`, reported in `parse_stats`): `records`, `afd`, `waf`, `apim`, `app`,
`skipped_category`, `bad_time`, `bad_record`, `bad_json`, `duplicates`, `edge_shield`,
`health_probe`, `allow_rejected`, `string_properties`, `apim_no_ip`, `dedup_overflow`,
`patch_orphans`, `late_folded`, `join_forced`, `forced_close`; for extra sources `mde_proc`, `kv`,
`aad_audit`, `aad_signin`, `graph`, `extras_rejected` (cheap rejects of 13.9),
`extras_episodes`, `extras_qualified`, `extras_dropped`. Counters from parallel tasks are
added up; they are part of the report and therefore part of the parity check.

**Per-category mapping** (raw key, case-insensitive → field):

* AFD: `trackingReference`, `httpMethod`, `httpVersion`, `requestUri` (host/path/query),
  `hostName` (wins over the URI host), `requestBytes`, `responseBytes`, `userAgent`, `clientIp`,
  `socketIp`, `timeTaken` (seconds), `securityProtocol` (`"TLS 1.2"`/`"TLSv1.2"` → `"1.2"`),
  `sslJA4`, `sni`, `httpStatusCode`, `httpStatusDetails` (→ `sub_status` when it differs),
  `pop`, `cacheStatus`, `errorInfo`, `result`, `originUrl`/`originName`/`backendHostname`
  (→ `backend_host`, `backend_path`, `origin_forwarded` unless all are `N/A`/empty),
  `referer`/`referrer`.
* APIM: `Method`, `Url`, `ResponseCode`, `BackendResponseCode`, `RequestSize`, `ResponseSize`,
  `durationMs`/`TotalTime`, `ApiId`, `OperationId`, `ApimSubscriptionId`, `ProductId`, `UserId`,
  `BackendUrl`, `Cache`, `ClientTlsVersion`, `ClientProtocol`, `callerIpAddress`,
  `RequestHeaders["User-Agent" | "X-Forwarded-For" | "X-Azure-Ref"]` (header names
  case-insensitive), `lastError.reason`/`LastErrorReason`, `lastError.source`/`LastErrorSource`,
  `correlationId`. Host is the `Url` host.
* App Service: `CIp`, `CsHost`, `CsMethod`, `CsUriStem`, `CsUriQuery` (`-` = none), `ScStatus`,
  `ScSubStatus`, `TimeTaken` (ms), `CsBytes`, `ScBytes`, `UserAgent`, `Referer`, `CsUsername`,
  `Result`, `ComputerName`. Resource = the site name.
* WAF → `WafHit`: `clientIP`, `socketIP`, `requestUri`, `host`, `policy`, `policyMode`,
  `ruleName`, `action`, `trackingReference`, `details.matches[]`.

---

## 6. Correlation and enrichment

### 6.1 Joins (`correlate.py`)

The joins are written once, as functions over one **join group** (all items sharing a join key,
in `(ts, id, seq)` order), and used three ways: by the JOIN stage of the parallel plan (section
2.3.3), by the small-input reference `correlate()`, and by the streaming `Correlator`.

```python
def join_t_group(items: Sequence[Item], cfg: Config, stats: Counter) -> list[WebRequest]
    """Joins 1 and 2 for one trackingReference: the access row gets its verdict, APIM rows
    their exact join, WAF rows beyond join_ttl of the access row (or with no access row) become
    one WAF-only request each per trackingReference. Adjacent duplicate ids are dropped first."""

def join_b_group(items: Iterable[Item | BFact], cfg: Config, stats: Counter
                 ) -> Iterator[WebRequest | Patch]
    """Joins 3 and 5 for one backend host|path key, as a two-pointer sweep over time: App
    Service requests come out with ref/corr set; AFD/APIM facts that matched come out as
    Patch(group, entity, ts, id, origin_status, sub_status). Memory is the time window."""

class BFact(NamedTuple):   # section 2.3.2: key, ts, id, latency_ms, ua_family, side ("afd"|"apim"),
    ...                    #   target group, target entity (its primary view)
class Patch(NamedTuple):   # target group, target entity, ts, id, origin_status, sub_status
    ...

def correlate(items: Iterable[Item], cfg: Config, stats: Counter | None = None) -> list[WebRequest]
    """Small-input reference: group by join key in memory, run the group functions, apply the
    patches, return requests sorted by (ts, id). WAF hits are consumed; requests come out with
    `waf`, `ref`, `corr`, `origin_status` and the correlate flags set. The parallel plan with any
    number of workers gives the same requests (tested)."""

class Correlator:
    """Streaming version with TTL buffers keyed by join key. Fed in arrival order; releases a
    request once the watermark (newest ts seen - cfg.lateness) has passed request.ts +
    cfg.join_ttl, **in (ts, id) order** from a heap, so downstream accumulators see time order.
    Buffers are bounded by join_buffer_max (oldest released early, stats['join_forced']). For
    input whose lateness is within cfg.lateness, the released set equals correlate()'s output
    (tested on synth). In `watch --workers N` one Correlator runs per join shard."""
    def __init__(self, cfg: Config) -> None
    def push(self, item: Item) -> list[WebRequest]      # requests released by this push
    def flush(self) -> list[WebRequest]                 # release everything (end of input)
    stats: Counter
```

| # | Join | Key | Effect |
|---|---|---|---|
| 1 | AFD access ↔ WAF | exact `trackingReference`, 1:N | `waf = waf.verdict(hits)` on the access request; the request is counted once. WAF hits with no access row within `join_ttl` become one synthetic request (`category="waf"`, flag `waf_only`, method `-`, status 403 if blocked else 0, IPs from the hit). Status 0 here means "unknown", not "no answer": it is never counted as `s0`, a backend error, a failed request or `s5xx_after_attack`. |
| 2 | AFD ↔ APIM | exact: APIM `X-Azure-Ref` header = `trackingReference` | APIM request: `ref`, `corr="exact"`, `xff` = AFD socket IP if the header was missing. AFD request: `origin_status` = APIM status. |
| 3 | AFD ↔ App Service | heuristic: `backend_host` = `CsHost`, `backend_path` = stem (or the AFD path), App Service `ts` ∈ [afd.ts - afd.latency - 5 s, afd.ts + 2 s], CIp in `afd_backend` | App Service: `ref`, `corr="strong"` when the UA is equal too, else `"weak"`; nearest in time wins, ties to the lower id. AFD: `origin_status`, and `sub_status` if empty. |
| 4 | Origin direct | negative | App Service CIp not in `afd_backend`, `apim_vips`, `trusted_proxies` or `allow_cidrs` → flag `direct`; in `afd_backend` → `via_afd`; in `apim_vips` → `via_apim`. APIM with `apim_behind_afd` and a caller IP outside `afd_backend` (and no exact join) → `direct`. Whether `direct` is an attack is decided later, against the learned fronted sites (section 10). |
| 5 | APIM → App Service | heuristic: APIM `backend_host`/`backend_path` = `CsHost`/stem, CIp in `apim_vips`, same time window as 3 | App Service `ref` = APIM id, `corr="weak"`; APIM `origin_status` = App Service status (lets `backend_errors` see the origin's 5xx and sub-status). |

AFD: `xff_spoof` is set when `client_ip != socket_ip` and the socket IP is not in
`trusted_proxies`.

Patches from the heuristic joins update the request's primary view; its copies (net copy, ip
copy of an API call) carry the fields known when they were made (section 2.3.3). An AFD/WAF row
from an allow-listed client is dropped by the parser (section 5.3), so an App Service or APIM row
behind it simply finds no partner.

Cross-session joins (`mark_distributed`, `mark_waf_then_success`, related sessions) run after
aggregation (section 8.3).

**As built** (`correlate.py`): `premark(r, cfg)` does the map-time work (join-4 flags,
`xff_spoof`, `known_scanner`, and `hostile` for requests needing no join); `finalize(r)` sets
`aspnet:viewstate` (from a WAF match variable) and `hostile` once the verdict is attached;
`join_key(item)` gives `t:<ref>`, `w:<id>` (a WAF row without a trackingReference), `b:<host>|<path>`
(host and path lower-cased) or `""`; `b_fact(r, cfg, group, entity)` builds a `BFact` (its `ref`
property is the AFD trackingReference or the APIM id). A WAF-only request has id
`wafonly|<trackingReference>`, its route and flags from `route.template`/`classify` on the WAF
row's path. Heuristic joins are one-to-one: App Service rows are matched in `(ts, id)` order, each
taking the nearest *unused* fact (found by an outward bisect walk, so a busy route costs a few
comparisons per row). `correlate()` applies patches to the request itself, so its view copies
carry them (the parallel plan patches the primary view only). The streaming `Correlator` matches
an App Service row once the watermark passes its ts + 247 s (latency cap 240 + 5 + 2), before
any front request that could be its partner is released; a patch for a front request still in
an open t: group is deferred until the group closes. Forced releases (`join_buffer_max`) close
the oldest group first, then release the oldest request; a patch whose front request was forced
out is counted in `patch_orphans`.

### 6.2 Enrichment (`enrich.py`)

```python
class Enricher:
    """Optional offline ASN / country from MaxMind-format mmdb files ([geo] extra: maxminddb).
    Without the package or the files it does nothing and says so in `status`."""
    def __init__(self, cfg: Config) -> None
    status: str                     # "off" | "asn" | "asn+geo" | "geo" | "unavailable: <reason>"
    def lookup(self, ip: str) -> tuple[int, str, str]   # (asn, country, threat); LRU of 262 144
    def apply(self, r: WebRequest) -> WebRequest   # r._replace(asn, country, threat), or r itself
                                                   #   when the lookup found nothing

def threat_match(ip: str, cfg: Config) -> str      # the matching threat_ips entry, or ""
def net_key(ip: str, asn: int, cfg: Config) -> str
    """'AS13335' when asn else subnet_of(ip, cfg.net_prefix_v4, cfg.net_prefix_v6)."""
```

The enricher looks up `best_ip` (section 5.3). It runs in the MAP stage, before any shuffle, so
the network key used to place `ip:` and `net:` entities (section 2.3.2) is known there. When the
enricher is off and there are no threat IPs, `apply` is the identity and costs nothing.

---

## 7. Entities and sessions (`sessionize.py`)

### 7.1 Views

Each request yields one **primary view** and zero or more **copies**. A view is
`(kind, entity, display)`; `entity` always carries the kind as a prefix.

| Category | Primary entity |
|---|---|
| AFD access, WAF-only | `ip:<socket_ip>`; if the socket IP is in `trusted_proxies`, `ip:<client_ip>` |
| APIM | `key:<resource>/<subscription>` if the subscription is set and not in `shared_subscriptions`; else `user:<resource>/<user>` if set; else `ip:<ip>` with ip = `xff`, else `client_ip` unless it is in `afd_backend`/`trusted_proxies`; else `origin:apim/<resource>` |
| App Service | flag `via_afd` or `via_apim` → `origin:app/<resource>`; else `ip:<CIp>`; with a `user` → also a `user:app/<resource>/<user>` copy |

**Joined App Service requests.** An App Service request that join 3 or 5 matched to its Front
Door or APIM request (`corr` set) is already in the client's own session: the front request
carries its origin status and sub-status. In its `origin:app/<site>` session it is counted in
`SessionAgg.joined` only, which feeds `site_via` (so `fronted()` still sees the site's whole
front-tier share) and nothing else: `requests`, edges, windows and every signal describe the
unjoined requests. Without this, the site session mixes every client's scanning, enumeration
and downloads and the site itself looks like an attacker. A session left with no unjoined
request gives its `site_via` counts and is then dropped (it holds no behaviour to fingerprint).

With `entity_mode="ip+ua"` every `ip:<addr>` becomes `ip:<addr>|<ua_family>`.

**Copies:**

* **ip copy of an API call.** An APIM request whose primary view is `key:` or `user:` also goes
  to `ip:<ip>` when an IP is known (as above) **and** it has no exact AFD join (the AFD request
  already represents it in that IP's session).
* **net copy of a hostile request** (`cfg.net_view`): every hostile request with a known,
  non-proxy client IP is copied to `net:<net_key>` (`net:AS13335` or `net:198.51.100.0/24`),
  unless its primary view is already `origin:`. The copy's `target` is the request's route, or
  `key:<subscription>` for APIM key errors. Net sessions turn "one request each from 400
  residential IPs" into something that can be analysed, as entraprint's `probe:` sessions do.

**Allow-lists:** health-probe records are dropped by the parser when they come from a probe
source (Front Door's backend, a trusted proxy, an internal address); a probe UA from anywhere
else is an ordinary request. **APIM X-Forwarded-For:** believed only when `CallerIpAddress` is
Front Door's backend or a trusted proxy (the client is then the right-most hop that is not a
trusted proxy); from any other caller the header is the caller's own claim: the caller is the
client, the claimed address is kept only as `xff_spoof` evidence, and it never sets
`known_scanner`. An exact AFD join gives the AFD socket address. A client in `allow_cidrs`
produces no `ip:`/`net:` views: its AFD/WAF rows are rejected at parse time, and its App Service
and APIM requests (flag `allow`) feed only `origin:`, `key:` and `user:`.
A client in `known_scanners` gets flag `known_scanner`; its sessions are analysed and reported
with `suppressed` set (section 12.4).

```python
class View(NamedTuple):
    kind: str          # "ip" | "key" | "user" | "net" | "origin"
    entity: str        # "ip:198.51.100.23", "key:contoso-apim/partner-acme", "net:AS13335", ...
    display: str       # "198.51.100.23", "API key partner-acme (contoso-apim)",
                       # "Hostile requests from AS13335", "Traffic via Front Door to shop-web"
    target: str = ""   # net copies: route or key the copy was about
    group: str = ""    # partition group (section 2.3.2): net_key for ip:/net:, else the entity
    peers: tuple[str, ...] = ()   # the other view entities of the same request

def views(r: WebRequest, cfg: Config) -> list[View]     # primary first, then copies; [] = dropped
    # entity strings and displays are built once per distinct (kind, key) through a bounded
    # cache (65 536), and interned; views of kinds that cfg.wants() rejects are not produced
def group_key(kind: str, entity: str, ip: str, asn: int, cfg: Config) -> str
```

In the parallel plan, each view travels to its partition as `(group, entity, ts, id, rank=1,
seq, wire(request), target, peers)`; the reduce task's merged input is therefore sorted by
entity and then by time, which is all the session logic below needs.

**As built** (`sessionize.py`): the ip copy and the net copy use the same client IP as the
primary view (AFD/WAF: `socket_ip`, or `client_ip` behind a trusted proxy; APIM: `xff`, else
`client_ip` unless it is an `afd_backend`/`trusted_proxies`/`apim_vips` address); a net copy
needs that IP not to be a proxy. The target of a net copy of an APIM key error is
`key:<subscription>`, or `key:<resource>` when the (invalid) key has no subscription name.
Displays depend on the entity only (`origin:app/<site>` is "Front-tier traffic to App Service
<site>", `origin:apim/<svc>` is "API calls without a client identity (<svc>)"), so they do not
depend on which request came first. `session_id(entity, start)` is a module function.

### 7.2 Sessions

Sessions are cut by one function, used by three drivers. Each driver asks a **factory**
(`aggregate.SessionAcc` in production, a list-keeping `Session` in tests and `show`) for a new
session object and calls its `add(r, view)`; `sessionize` never holds requests itself.

```python
@dataclass
class Session:                       # small inputs: tests, `show --entity`, debugging
    entity: str
    kind: str
    display: str
    start: float
    events: list[WebRequest] = field(default_factory=list)
    targets: Counter[str] = field(default_factory=Counter)  # net: targets of the copies
    peers: Counter[str] = field(default_factory=Counter)    # other view entities of the same requests
    truncated_events: int = 0                               # requests after `window`

    @property
    def end(self) -> float
    @property
    def session_id(self) -> str     # f"{entity}@{start:%Y%m%dT%H%M%SZ}"

    def add(self, r: WebRequest, view: View) -> None

class SessionLike(Protocol):         # what a factory returns (Session, aggregate.SessionAcc)
    entity: str; kind: str; start: float; n: int
    def add(self, r: WebRequest, view: View) -> None
    def truncate(self, r: WebRequest, view: View) -> None   # a request after `window`: counted only

Factory = Callable[[View, float], SessionLike]      # (view, start) → empty session
    # Session.new(view, start) (passing the class Session is accepted too) and
    # aggregate.acc_factory(cfg), which builds SessionAcc(view, start, cfg)

class Sessionizer:
    """Batch driver over input sorted by (entity, ts, id): only the current entity's session is
    open. Splits on idle_gap and max_session, applies window (later requests only increment
    `truncated`), drops sessions under min_events_ip (ip:) / min_events (others). Yields closed
    sessions in input order; the REDUCE stage re-sorts its output by (start, entity)."""
    def __init__(self, cfg: Config, factory: Factory) -> None
    def feed(self, view: View, r: WebRequest) -> Iterator[SessionLike]
    def close(self) -> Iterator[SessionLike]

def sessionize(requests: Iterable[WebRequest], cfg: Config,
               factory: Factory = Session) -> list[SessionLike]
    """Small batch: views of every request, sorted by (entity, ts, id), through a Sessionizer.
    Result sorted by (start, entity)."""

class StreamingSessionizer:
    """Open sessions per entity; push() returns sessions closed by this request; advance(watermark)
    closes sessions idle for idle_gap before the watermark or older than max_session, found
    through a heap of (last + idle_gap, entity) so advance costs O(closed log n), not a scan.
    Requests later than the watermark of their entity's closed session start a new session
    (counted in stats['late']). Bounded by max_open_sessions (section 2.6). In `watch --workers
    N` one runs per entity shard."""
    def __init__(self, cfg: Config, factory: Factory) -> None
    def push(self, view: View, r: WebRequest) -> list[SessionLike]
    def advance(self, watermark: float) -> list[SessionLike]
    def flush(self) -> list[SessionLike]
    stats: Counter
```

### 7.3 Hostile requests

`WebRequest.hostile` is true when any of:

* `waf` is set and `waf.matched`;
* status in {401, 403, 405, 429}, or status 404 on a non-static path;
* `error` in `HOSTILE_APIM_ERRORS` or `HOSTILE_AFD_ERRORS`;
* any `payload:` flag;
* an `aspnet:tilde`, `aspnet:diag` or `aspnet:bin` flag on a non-2xx response (probing for
  short names, handlers and internals).

It is computed once, when the request's joins are done (in the join stage, since it needs the
WAF verdict; at map time for requests that need no join), and kept as the `hostile` bit so the
views and the accumulators do not recompute it.

---

## 8. Aggregates (`aggregate.py`)

The portable intermediate representation, as in both siblings. Everything the fingerprint needs
comes from it, so it can be exported, reloaded, or produced by another system (an ADX/KQL
`summarize`) without the raw logs.

`Edge` and `SessionAgg` are the *output* form: dataclasses, built once per session by
`SessionAcc.finish()`. They are never built per request. The accumulators `EdgeAcc` and
`SessionAcc` (section 2.2 has the layout) are the working form; every field below says how it
is accumulated when that is not a plain sum.

### 8.1 `Edge`

```python
@dataclass
class Edge:
    host: str
    method: str
    route: str
    category: str = ""            # category of the first request
    api: str = ""
    operation: str = ""
    static: bool = False
    sensitive: str = ""           # family, "" if none
    secret: bool = False
    login: bool = False
    script: bool = False
    requests: int = 0
    ok: int = 0                   # WebRequest.ok
    s2xx: int = 0
    s3xx: int = 0
    s4xx: int = 0
    s5xx: int = 0
    s0: int = 0                   # status 0 / 499
    s401_403: int = 0
    s404: int = 0
    s429: int = 0
    waf_matched: int = 0
    waf_blocked: int = 0
    waf_through: int = 0          # matched, not blocked, and reached the origin with 2xx/5xx
    bytes_in: int = 0
    bytes_out: int = 0
    max_bytes_out: int = 0
    lat_sum: float = 0.0          # ms
    lat_max: float = 0.0
    first: float = 0.0
    last: float = 0.0
    iv_mean: float = 0.0          # mean gap between requests on this edge (s); 0 with < 2
    iv_cv: float | None = None    # stdev / mean of the gaps; None with < 3 requests
                                  #   (Welford's online mean/variance; population stdev)
    distinct_ids: int = 0         # distinct {id}/{guid}/{hex} values (exact up to 4096, then capped)
    ids_sample: list[str] = field(default_factory=list)   # first 8 by value order
    ids_monotonic: bool = False   # numeric ids increase in >= 90% of consecutive requests
    qkey_sets: int = 0            # distinct query-key tuples
    query_keys: list[str] = field(default_factory=list)   # union, sorted, <= 16
    login_failed: int = 0         # login edges: 400/401/403/429, or 200 under stuffing_small_body
    login_ok: int = 0             # login edges: 301/302/303, or 200 at/over stuffing_small_body
    errors: dict[str, int] = field(default_factory=dict)  # error / LastErrorReason → count
    # timing from the edge's interval histogram (section 13.2); 0.0 with < beacon_min requests
    period_s: float = 0.0         # mean gap inside the mode window
    jitter_s: float = 0.0         # standard deviation inside the mode window
    periodic_share: float = 0.0   # (mode window + missed beats at 2x, 3x) / gaps
```

### 8.2 `SessionAgg` (schema version 2)

Schema 2 (classification, section 13.14) adds one field, `xm`: the execution-metric block of
the session's `XAcc` accumulator (`xmetrics.py`, rates, gaps, bursts, concurrency, reactions,
recovery, first limit; bounded state, no transcendental functions). A schema-1 aggregate reads
with `xm = None`, and its session is classified `unknown` with the reason `older_aggregate`.

```python
SCHEMA_VERSION = 2

@dataclass
class SessionAgg:
    session_id: str
    entity: str
    display: str
    kind: str
    start: float
    end: float
    requests: int
    truncated: int
    last_ok: float = 0.0          # time of the last ok request (drop_benign_nets, projections)
    joined: int = 0               # origin:app only: App Service requests joined to their front
                                  #   request (section 7.1); counted for site_via, nothing else
    edges: list[Edge] = field(default_factory=list)        # sorted by (-requests, host, method, route)
    categories: dict[str, int] = field(default_factory=dict)
    hosts: dict[str, int] = field(default_factory=dict)
    resources: dict[str, int] = field(default_factory=dict)
    methods: dict[str, int] = field(default_factory=dict)
    status_classes: dict[str, int] = field(default_factory=dict)
    ua_families: dict[str, int] = field(default_factory=dict)
    ja4s: dict[str, int] = field(default_factory=dict)
    ips: dict[str, int] = field(default_factory=dict)      # client IPs (best_ip), top 64
    nets: dict[str, int] = field(default_factory=dict)     # net_key of each IP, top 64
    asns: dict[str, int] = field(default_factory=dict)     # "AS13335" (enriched only)
    countries: dict[str, int] = field(default_factory=dict)
    apis: dict[str, int] = field(default_factory=dict)     # "api/operation"
    subscriptions: dict[str, int] = field(default_factory=dict)  # keys seen (ip: sessions)
    tls: dict[str, int] = field(default_factory=dict)
    http_versions: dict[str, int] = field(default_factory=dict)
    cache: dict[str, int] = field(default_factory=dict)
    errors: dict[str, int] = field(default_factory=dict)
    # WAF (each request counted once)
    waf_groups: dict[str, int] = field(default_factory=dict)
    waf_rules: dict[str, int] = field(default_factory=dict)      # "SQLI/942100"
    waf_modes: dict[str, int] = field(default_factory=dict)
    waf_actions: dict[str, int] = field(default_factory=dict)    # final_action
    waf_custom: dict[str, int] = field(default_factory=dict)
    waf_vars: list[str] = field(default_factory=list)            # match variable names, <= 16
    bots: dict[str, int] = field(default_factory=dict)           # bad / unknown / good
    challenges: dict[str, int] = field(default_factory=dict)     # issued / pass / block
    waf_through: int = 0
    waf_through_ok: int = 0       # ... of which 2xx
    # volumes and windows
    bytes_in: int = 0
    bytes_out: int = 0
    burst_routes: int = 0         # max distinct non-static routes within cfg.burst_window
    tempo: int = 0                # max requests within cfg.burst_window
    fail_burst: int = 0           # max 401/403 within cfg.failure_window
    distinct_routes: int = 0      # non-static
    distinct_404_routes: int = 0  # non-static
    sensitive: dict[str, list[str]] = field(default_factory=dict)  # family → routes (<= 5 each)
    sensitive_ok: list[str] = field(default_factory=list)          # "METHOD route" of 2xx on a
                                                                   #   secret family, <= 10
    s5xx_after_attack: int = 0    # 5xx / status 0 after the first WAF match or payload flag
    payloads: dict[str, int] = field(default_factory=dict)         # payload kind → requests
    # front tier
    xff: dict = field(default_factory=dict)  # {"spoofed": n, "client_ips": distinct, "bogon": n,
                                             #  "examples": [<= 5 client IPs]}
    sni_mismatch: int = 0
    direct: dict[str, int] = field(default_factory=dict)  # resource → origin-direct requests
    direct_hosts: list[str] = field(default_factory=list)
    unusual_methods: dict[str, int] = field(default_factory=dict)
    old_tls: int = 0              # TLS 1.0 / 1.1
    http10_browser: int = 0       # HTTP/1.0 with a browser UA family
    threat: list[str] = field(default_factory=list)       # threat-intel entries hit
    # what successful requests used: only these become history
    ok_routes: list[str] = field(default_factory=list)    # "host|METHOD route", non-static
    ok_hosts: list[str] = field(default_factory=list)
    ok_methods: list[str] = field(default_factory=list)
    ok_ua_families: list[str] = field(default_factory=list)
    ok_ja4s: list[str] = field(default_factory=list)
    ok_nets: list[str] = field(default_factory=list)
    ok_countries: list[str] = field(default_factory=list)
    ok_apis: list[str] = field(default_factory=list)
    ok_status_classes: list[str] = field(default_factory=list)
    # views and cross-session marks
    targets: dict[str, int] = field(default_factory=dict)  # net: what the copies targeted
    peers: dict[str, int] = field(default_factory=dict)    # other entities sharing requests, top 16
    known_scanner: bool = False
    distributed: dict = field(default_factory=dict)        # mark_distributed: {"mode": "scan"|
                                                           #  "stuffing", "networks": n, "target": t}
    waf_then_success: list[dict] = field(default_factory=list)  # {"route", "blocked_on", "ok_on", "after_s"}
    # sequences, timing, retries and stages (MotifAcc, section 13.2)
    motifs: list[list] = field(default_factory=list)        # [[class motif, count], ...] <= motif_top_k,
                                                            #   by (-count, motif): "N+>S>X"
    route_motifs: list[list] = field(default_factory=list)  # [["GET /a>POST /b+", count], ...] <= 4
    step_head: str = ""           # first 24 collapsed symbols, "R>F>R>l+>L"
    steps: int = 0                # length of the collapsed sequence
    gap_hist: list[int] = field(default_factory=list)       # 16 log2 buckets of non-static gaps
    subsecond: int = 0            # gaps < 1 s
    think_p50: float = 0.0        # median gap (s), interpolated from gap_hist
    period_s: float = 0.0         # best periodic edge (13.2), with
    jitter_s: float = 0.0
    periodic_share: float = 0.0
    period_edge: str = ""         # "METHOD route"
    routes_window: int = 0        # max distinct non-static routes within agentic_window
    static_requests: int = 0
    mutation_routes: int = 0
    mutation_max: int = 0
    moved_on: int = 0
    mutation_through: int = 0
    mutation_examples: list[str] = field(default_factory=list)   # <= 5
    mutation_methods: int = 0     # routes tried with >= 2 methods
    mutation_encoded: int = 0     # variants that were double-encoded
    stages: dict[str, list] = field(default_factory=dict)  # stage → [first ts, requests]
    stage_order_ok: bool = False
    uploads: list[str] = field(default_factory=list)       # "METHOD route" of U steps, <= 8
    shell_calls: int = 0          # C steps
    aspnet: dict[str, int] = field(default_factory=dict)   # aspnet kind → requests
    aspnet_routes: int = 0        # distinct non-static routes with an aspnet flag
    viewstate_500: int = 0        # ViewState POSTs to .aspx answered 500
    viewstate_ok_after_500: int = 0
    agent_ua: list[str] = field(default_factory=list)      # agent_uas entries matched, sorted

    def to_dict(self) -> dict          # asdict + {"v": SCHEMA_VERSION}
    @classmethod
    def from_dict(cls, d: dict) -> "SessionAgg"
        """Rejects a different "v" with ValueError (no silent misreads); unknown keys ignored."""

class EdgeAcc: ...                                 # section 2.2
class SessionAcc:
    """The accumulator (section 2.2). A Sessionizer factory: SessionAcc(view, start)."""
    __slots__ = (...)
    def add(self, r: WebRequest, view: View) -> None   # O(1) amortised
    def finish(self, cfg: Config) -> SessionAgg        # sorts what the schema sorts, applies caps

def aggregate(s: Session, cfg: Config) -> SessionAgg   # feeds s.events through a SessionAcc
def max_distinct_in_window(times_keys: list[tuple[float, str]], window: float) -> int   # entraprint;
def max_count_in_window(times: list[float], window: float) -> int                       #   kept as
    # the reference the deque windows of SessionAcc are tested against

def write_aggs(path: Path, aggs: Iterable[SessionAgg], cfg: Config) -> int
    """gzip JSONL (section 12.1): a header line, then one to_dict() per line (dumps_compact)."""
def iter_aggs(path: Path) -> Iterator[SessionAgg]    # streams either format of section 12.1
```

### 8.3 Across sessions

Each function below has a whole-list form (small inputs, tests) and a scale form that the
parallel plan uses (section 2.3.5); both give the same marks.

```python
def drop_benign_nets(aggs: list[SessionAgg], cfg: Config) -> list[SessionAgg]
    """entraprint's drop_typos for the web: a net: session is dropped when it touched at most
    distributed_max_targets targets, its hostile requests are only 404/401 with no WAF match and
    no payload, and an ip: session from the same network has an ok request after it in the batch.
    (A user mistypes a URL or a password, then carries on.)
    Scale form: NetGroupFilter, fed the sessions of one partition group in (entity, start) order.
    ip: entities sort before net: ones, so it only needs the group's latest ip: `last_ok` when
    it reaches the net: sessions; O(1) memory per group."""

class NetGroupFilter:
    def feed(self, agg: SessionAgg) -> SessionAgg | None    # None = dropped; net: sessions are
                                                            #   held until the group ends
    def end_group(self) -> list[SessionAgg]

def mark_distributed(aggs: list[SessionAgg], cfg: Config) -> None
    """entraprint's mark_spray for the web. A *thin* net: session touched at most
    distributed_max_targets targets. Its mode is "stuffing" if most of its requests were login
    attempts or APIM key/token errors, else "scan". For each (mode, target), thin sessions whose
    start lies within distributed_window of each other are counted (sliding window over starts);
    when >= distributed_networks distinct networks share a target, every one of them gets
    agg.distributed = {"mode", "networks", "target"} (the largest group wins if several).
    Scale form: distributed_marks(projections) in the parent over ThinNet projections
    (session_id, start, mode, targets, cluster key) only; returns {session_id: distributed}."""

def mark_waf_then_success(aggs: list[SessionAgg], cfg: Config) -> None
    """COR-003: an entity (or its /24) blocked by the WAF on a route of host A, that gets an ok
    response on the same route template on another host or directly at the origin within
    waf_success_window. Sets agg.waf_then_success on the succeeding session.
    Scale form: the parent merges the partitions' WafBlock projections (entity, /24, host,
    route, ts) into a BlockIndex (capped, section 2.6) keyed by entity and by /24; the FPRINT
    pass checks each session's ok edges against it."""

def to_aggs(sessions: list[Session], cfg: Config) -> list[SessionAgg]
    """Small inputs: aggregate every session, then drop_benign_nets, mark_distributed,
    mark_waf_then_success. Sorted by (start, entity)."""

def projections(agg: SessionAgg, cfg: Config) -> Projections
    """What one session contributes to the parent's cross-session work (section 2.3.5):
    ThinNet | None, WafBlock entries, BatchStats keys, first-use keys, site_via counts."""
```

---

**As built** (`aggregate.py`):

* `SessionAcc(view, start, cfg=None)` (default `Config()`); `acc_factory(cfg)` is the Sessionizer
  factory. The plain per-request counters (category, host, resource, method, status class, UA
  family, JA4, IP, net, ASN, country, API, subscription, TLS, HTTP version, cache, error, unusual
  method) go in as **one signature tuple** per request (`sig`, up to `SIG_CAP` = 4 096 distinct per
  session, then per-field counting); the `ok_*` sets likewise (`oksig`). Signatures are exploded
  into the per-field counters in first-seen order at `finish()`, so the 64-value caps admit
  exactly the values a per-field count would. This took `SessionAcc.add` from ~104k to ~129k
  views/s on the synthetic day.
* `MotifAcc` is created as `motifs.MotifAcc(cfg)`, imported on first use; until `motifs.py`
  exists the sequence fields keep their defaults. `SessionAcc` keeps the `probed` state passed to
  `motifs.step_symbol(r, probed)` (true after a `B`, `M`, `P`, `l`, `K` step, or an `A` step with
  a non-read method). Per-edge `period_s`/`jitter_s`/`periodic_share` are computed here from the
  edge interval histogram (`interval_timing`); the session's period fields default to the best
  edge's (highest `periodic_share x log2(n)`), and `MotifAcc.finish` may refine them.
* `qsets` keeps up to `QSET_CAP` = 1 024 query-key tuples per edge (not 64): `cache_bust` needs
  `qkey_sets / requests >= 0.5` on sessions of hundreds of requests.
* `waf_through` counts a request that matched an **attack** group (`waf.ATTACK_GROUPS`), was not
  blocked, and got a 2xx or 5xx (bot-manager log rows alone do not count).
* `login_failed`/`login_ok` count only non-read methods (not GET/HEAD/OPTIONS): fetching the
  login page is not a login attempt.
* `waf_rules` labels are `"GROUP/ruleid"`; a verdict keeps rule ids and groups apart, so the
  group of a DRS rule is found by its numeric family (942xxx → SQLI, ...), a bot rule by the
  `*Bots` group, otherwise by elimination.
* `drop_benign_nets` accepts 404, 401 and 403 answers (no WAF match, no payload), needs the
  net: session to come from ONE address (several addresses failing together are not a typo,
  even if one of them then gets in), and an ip: session of that address's /24 (/64) whose
  `last_ok` is later than the net: session's start. With ASN enrichment the /24s of a net:
  session (its `ips`) are its networks, both here and in `distributed_marks`.
* `mark_distributed`: a session in several qualifying windows or targets keeps the largest
  network count (ties: the smaller target); `distributed_marks` computes each session's maximum
  over the windows that contain it with a monotone deque (linear).
* `waf_blocks(agg, cfg)` gives the `WafBlock(entity, net, host, route, ts)` projections, `ts`
  being the blocked edge's first request; `BlockIndex(cap)` with `add()`/`check(agg, cfg)`;
  successes on the same host count only for App Service (origin-direct) edges.
* Other helpers: `agg_group(agg, cfg)`, `thin_net(agg, cfg)`, `site_via_counts(agg)`,
  `interval_timing(ivh, gaps)`; `Projections` is a NamedTuple `(session_id, start, entity, thin,
  blocks, batch_routes, batch_uas, first_use, site_via)`.

## 9. Profiles (`baseline.py`)

History for the novelty pillar. **Only successful requests become history** (`ok_*` lists): a
scan or a stuffing run never makes the attacker's routes or networks normal. Sets are capped and
idle entities are evicted, because per-IP entities can run into the millions (neither sibling
bounds this).

**Compact layout.** Millions of profiles must fit in memory, so a profile is not ten Python
sets. Every set value is an id in a per-field `Vocab` (append-only `str ↔ int`, strings
interned). A `Profile` is a `__slots__` object holding its scalars, bit masks for the small
fixed sets (`hours`: 24 bits; `status_classes`: 6 bits; `full`: a bit per set name), and **one**
`array('I')` with every other set's ids, each set's slice sorted, plus a 9-entry offset tuple.
Membership is a `bisect` in the slice. A typical client profile costs about 250 bytes including
its dict entry, so 5 million profiles take about 1.3 GB. The set semantics below are unchanged;
`Profile.set(name) -> frozenset[str]` gives the strings back for tests and `show`.

```python
_SETS = ("routes", "hosts", "methods", "ua_families", "ja4s", "nets", "countries", "apis",
         "hours", "status_classes")

class Vocab:
    def id(self, s: str) -> int ; def str(self, i: int) -> str ; def __len__(self) -> int

class Profile:
    __slots__ = ("sessions", "first_seen", "last_seen", "max_requests", "max_bytes_out",
                 "hours", "status_classes", "full", "ids", "offsets")
    def has(self, name: str, value: str) -> bool     # value absent from the vocab → False
    def size(self, name: str) -> int
    def set(self, name: str) -> frozenset[str]
    # routes are "host|METHOD route"; hours are UTC start hours "00".."23"

class PopularityTable:
    """key → up to popularity_cap entity hashes (crc32 of the entity, uint32), in arrival order;
    at most popularity_keys keys, the rest counted in a seeded count-min sketch (section 2.6).
    Saved as a key string table plus CSR arrays (.npy), memory-mapped by workers."""
    def add(self, key: str, entity: str) -> None
    def count(self, key: str, exclude: str) -> int     # 'at least' when saturated

class FirstUse:
    """The as-of popularity of section 2.3.5: key → the first popularity_cap (start, entity)
    first uses, merged from the partitions. count(key, before=(start, entity), exclude) gives the
    same number a sequential ProfileStore would have had at that session. Keys are admitted in
    the order of their first use, so the popularity_keys limit and the count-min overflow fall
    on the same keys as in the sequential run."""

class ProfileStore:
    def __init__(self, cfg: Config) -> None
    profiles: dict[str, Profile]
    vocab: dict[str, Vocab]               # one per set name
    route_entities: PopularityTable       # "METHOD route" → entities (capped at popularity_cap)
    ua_entities: PopularityTable
    ja4_entities: PopularityTable
    site_via: dict[str, list[int]]        # App Service resource → [via front tier, total] (origin:
                                          #   sessions count as via, ip: sessions with `direct` as not)
    window_start: float | None

    def get(self, entity: str) -> Profile | None
    def established(self, ts: float) -> bool           # ts - window_start >= warmup_days
    def update(self, agg: SessionAgg) -> None
        """sessions, first/last_seen, max_requests, max_bytes_out always; hours and the sets from
        ok_* only. A set at profile_set_cap stops growing and its name goes into `full`.
        Global maps: entity added to route_entities["METHOD route"] (from ok_routes, host dropped),
        ua_entities, ja4_entities, unless the set is at popularity_cap. Kinds net and origin update
        only `site_via` and the counters: they never build per-entity novelty history."""
    def popularity(self, table: str, key: str, exclude: str) -> int
        """Entities other than `exclude` in route_entities / ua_entities / ja4_entities[key];
        popularity_cap means 'at least that many'."""
    def fronted(self, site: str) -> bool
        """site in cfg.fronted_sites, or site_via total >= fronted_min_requests and the via share
        >= fronted_share."""
    def evict(self, now: float) -> int
        """Drop profiles idle > profile_ttl_days, then the oldest last_seen (ties: entity) above
        profile_max_entities. Called only at the end of build / extend / learn (section 2.6)."""
    def merge(self, other: "ProfileStore") -> None     # partition results; entities are disjoint
    def save(self, d: Path) -> None
    @classmethod
    def load(cls, d: Path, cfg: Config, *, partition: tuple[int, int] | None = None) -> "ProfileStore"
        """partition=(p, n) keeps only entities whose group is in partition p of n (a FPRINT
        worker needs only its own entities)."""
```

On disk (section 12.2): `profiles/` holds `vocab.json.gz`, `PROFILE_SHARDS` (64, a fixed part of
the state format) files `pNN.jsonl.gz` by `crc32(group) % 64`, one entity per line (`[entity,
sessions, first_seen, last_seen, max_requests, max_bytes_out, hours, status_classes, full,
{set: [ids...]}]`, written with `dumps_compact` in entity order), `site_via.json`, and the
popularity tables as `.npy`. With the default `partitions = 64` a FPRINT worker reads exactly one
profile file. Evicting only removes `profiles` entries; popularity tables are rebuilt from the
surviving profiles' routes at save, so they shrink too.

**As built** (`baseline.py`): `Profile` has one more slot, `group` (the partition group, from
`aggregate.agg_group`), written as the 11th element of each profile line and used for the shard
and for `load(partition=...)`; `profiles/meta.json` holds `window_start`. The vocabulary is
compacted on save (only values still used, sorted), so the saved bytes are deterministic and
gzip files are written with `mtime=0`. The count-min overflow sketch is created on first use
(`LazyCountMin`: `sketch.CountMin` when it offers `add`/`estimate`/`rows`, else a local
equivalent) and saved only when it exists. Popularity tables are rebuilt from the surviving
profiles at save only after `evict()` removed something. `FirstUse(cap, max_keys)` with
`add(table, key, start, entity)`, `count(table, key, before, exclude)`, `merge()` and
`from_aggs(aggs, cfg)`; for keys past `popularity_keys` it answers from its entries (the
sequential run would use the count-min, which can only be higher; a parity gap above a million
distinct routes only).

---

## 10. The fingerprint and its signals (`fingerprint.py`)

### 10.1 Objects

```python
SEVERITY_WEIGHT = {1: 2.0, 2: 4.0, 3: 6.0}
KIND_NAMES = {"ip": "Client", "key": "API key", "user": "User", "net": "Network", "origin": "Origin"}

@dataclass
class Signal:
    pillar: str        # "novelty" | "pace" | "structure"
    kind: str          # one of SIGNAL_KINDS
    severity: int      # 1 (weak) .. 3 (strong)
    text: str          # human-readable; goes into the fingerprint text
    details: list[str] = field(default_factory=list)   # display only
    tags: list[str] = field(default_factory=list)      # become tokens; lower-case, no spaces
    refs: list[str] = field(default_factory=list)      # extra catalogue ids beyond SIGNAL_IDS

@dataclass
class Fingerprint:
    session_id: str
    entity: str
    display: str
    kind: str
    start: float
    end: float
    features: dict
    signals: list[Signal]          # stable-sorted by severity, descending
    text: str                      # lazy (built from features and signals on first access)
    tokens: dict[str, float]

    def to_dict(self) -> dict

@dataclass
class BatchStats:
    """What the live batch itself says about popularity, so a page deployed today and visited by
    hundreds of new clients is not 'rare' for each of them."""
    route_entities: dict[str, int] = field(default_factory=dict)  # "METHOD route" → entities in batch
    ua_entities: dict[str, int] = field(default_factory=dict)      #   (counts saturate at popularity_cap)
    @classmethod
    def from_aggs(cls, aggs: Iterable[SessionAgg]) -> "BatchStats" # kinds ip/key/user, ok routes
    def merge(self, other: "BatchStats") -> None   # partitions hold disjoint entities: counts add

SIGNAL_KINDS: tuple[str, ...]      # every kind in the table below, in table order

def fingerprint_agg(agg: SessionAgg, profiles: ProfileStore, cfg: Config,
                    batch: BatchStats | None = None, first_use: FirstUse | None = None) -> Fingerprint
    """Pure: no mutation of agg or profiles. Deterministic. With first_use (in-order baselines
    run in parallel, section 2.3.5), store-wide popularity is read as of this session from it
    instead of from profiles' popularity tables. Hot-path care: signal checks that need only
    counters run before those that walk edges, every walk over edges is a single pass, and the
    text is built only when asked (Fingerprint.text is a lazy property; detection builds it for
    reported anomalies only)."""
```

### 10.2 Gating

* Novelty applies to kinds `ip`, `key`, `user` only. `net` sessions never succeed and `origin`
  sessions are a site's whole front-tier traffic, so judging their novelty would fire every
  novelty signal at once (entraprint learned this with probe sessions).
* An entity with fewer than `min_history` sessions gets `new_client` (severity 1) instead of the
  per-entity novelty signals. A set named in `profile.full` is not used for novelty.
* Store-wide rarity (`rare_route`, `rare_ua`, `rare_ja4`) needs `profiles.established(start)`.
  The batch counts in `BatchStats` add to the baseline popularity. `rare_route` skips a route the
  entity itself already used (a key's own API operations are rare only because no one else has
  that key: its habit, not evidence).
* **Shared keys.** A key/user with `min_history` sessions whose profile spans more than
  `stable_max_networks` networks (a public client's key, such as a mobile app's) mixes many
  clients in every session. When every request of the session carries a client IP, each one is
  also in that client's `ip:` session (the AFD request of an exact join, or the ip copy), so the
  per-client signals `id_enumeration`, `large_response`, `volume_spike` and `failure_burst` are
  left to those sessions. Without client IPs (APIM without `CallerIpAddress`) they stay on the
  key, the only witness.
* Static edges never count for novelty, routes, crawl or enumeration; they do count for volume
  and bytes.
* A session flagged `known_scanner` is fingerprinted normally; suppression happens in the engine.

### 10.3 Signal table

Severity "3↑" means the text and the tag `success` record that the hostile pattern was followed
by a success; the severity is already 3. Catalogue ids are in section 16.

| Kind | Pillar | Fires when | Severity | Tags |
|---|---|---|---|---|
| `new_client` | novelty | ip/key/user with < `min_history` sessions | 1 | kind |
| `novel_route` | novelty | ok non-static routes not in `profile.routes` | 2; 3 if any is sensitive or a write to a script | up to 5 routes (`get_/orders/{id}`) |
| `novel_host` | novelty | ok hosts not in `profile.hosts` | 2 | hosts |
| `novel_api_operation` | novelty | ok `apis` not in `profile.apis` | 2; 3 if any is a write method | "api/op" |
| `novel_method` | novelty | ok methods not in `profile.methods` | 1; 2 for PUT/PATCH/DELETE | methods |
| `novel_ua_family` | novelty | UA families not in `profile.ua_families` | 1 for ip; 2 for key/user | families |
| `novel_ja4` | novelty | JA4s not in `profile.ja4s` | 1 for ip; 2 for key/user | (none: JA4 is a token already) |
| `novel_network` | novelty | key/user, `len(profile.nets) <= stable_max_networks`, nets not in profile | 2 | nets |
| `novel_country` | novelty | key/user, enriched, countries not in profile | 2 | countries |
| `unusual_hour` | novelty | key/user, start hour more than 1 h from every profile hour | 1 | hour |
| `rare_route` | novelty | an ok non-static route with >= `rare_route_min_requests` requests, popularity (baseline + batch, other entities) <= `rare_max_entities` | 2; 3 for a write to a script route | routes |
| `rare_ua` | novelty | a UA family (not `none`) with popularity <= `rare_max_entities` | 1 | family |
| `rare_ja4` | novelty | a JA4 with popularity <= `rare_max_entities` | 1 | — |
| `machine_speed_crawl` | pace | `burst_routes >= crawl_routes`, or (not origin) `routes_window >= crawl_window_routes` (a sustained crawl: 100 distinct paths in 5 minutes) | 3; 1 for a verified good bot: the WAF classed every bot row `GoodBots`, or every UA family is a good bot AND every address is in `good_bot_cidrs` (a good-bot UA alone is a claim) | — |
| `request_flood` | pace | `tempo >= flood_requests`, or s429 share >= `flood_429_ratio` with >= `flood_min_requests` | 3 | `429` if by ratio |
| `periodic_beacon` | pace | an edge with >= `beacon_min` requests, `iv_mean >= beacon_min_iv`, `iv_cv <= beacon_cv`, route not in `profile.routes`, and not (route popular — popularity >= `popular_route_entities` — and the edge's ok share >= 0.9). Not for kinds net/origin | 3 | route, `iv:<int seconds>` |
| `failure_burst` | pace | `fail_burst >= failure_burst` | 2; 3↑ if a login edge also has `login_ok` | — |
| `volume_spike` | pace | history, `requests >= volume_factor × profile.max_requests` and >= `volume_min` | 2 | — |
| `path_enumeration` | structure | `distinct_404_routes >= enum_404_routes`, or 404 share >= `enum_404_ratio` with >= `enum_min_requests` | 3 | — |
| `sensitive_route_probe` | structure | >= `sensitive_probe_routes` distinct sensitive routes, or any `sensitive_ok` | 3 (3↑ with `sensitive_ok`) | families, `success` |
| `host_sweep` | structure | one non-static route other than `/` on >= `host_sweep_hosts` hosts | 2; 3 if most were 404 | route |
| `waf_attack` | structure | any request with an attack group matched | 3 if any was blocked; 2 if all were detection mode or log/anomaly scoring only | groups lower-case, `detection` |
| `waf_bypass_success` | structure | `waf_through >= 1` | 3 | groups, `ok` if `waf_through_ok` |
| `waf_rule_family_spread` | structure | >= `waf_family_rules` distinct rule ids in one group | 3 | group |
| `bot_manager` | structure | bot class `bad` (3), JS challenge issued without pass (2), `unknown` (1) | max of those | `bad` / `challenge` / `unknown` |
| `credential_stuffing` | structure | login attempts (`login_failed + login_ok`) >= `stuffing_min` and failed share >= `stuffing_fail_ratio` | 3 (3↑ when `login_ok > 0`) | `success` |
| `api_key_guessing` | structure | APIM key errors >= `key_guess_min` | 3 | — |
| `token_abuse` | structure | APIM token errors >= `key_guess_min` | 2 | reasons |
| `quota_exhaustion` | structure | APIM quota errors >= `key_guess_min` (key/user/ip) | 2 | — |
| `ip_churn_key` | structure | key/user with >= `key_ip_churn` distinct nets, and (no history, or `len(profile.nets) <= stable_max_networks`) | 2; 3 with `novel_ua_family` | — |
| `id_enumeration` | structure | an edge with `distinct_ids >= id_enum_ids` and (at least two of 2xx/403/404 present, or `ids_monotonic`) | 3 | route, `monotonic` |
| `large_response` | structure | `bytes_out >= large_response_bytes`, or history and `bytes_out >= large_response_factor × profile.max_bytes_out` and >= 1 MB | 2; 3 if the session also has `waf_attack`, `id_enumeration` or `sensitive_ok` | — |
| `large_upload` | structure | `bytes_in >= large_upload_bytes` and `>= upload_ratio × bytes_out` | 2 | — |
| `backend_errors` | structure | (5xx + status 0 + `Origin*` errors + APIM backend 0) >= `backend_error_min` and (share >= `backend_error_ratio`, or `s5xx_after_attack >= backend_error_min`: a few 500s inside an injection run are the exploitation attempt) | 2; 3 if `s5xx_after_attack > 0` (possible exploitation); origin kind max 2 | — |
| `scanner_ua` | structure | a scanner UA family | 3 | family |
| `scripted_client` | structure | a scripted (non-scanner) UA family, not already in the profile | 1 | family |
| `client_switch` | structure | ip kind: a browser family and a scripted family in one session | 2 | families |
| `xff_mismatch` | structure | ip kind: spoofed client IPs that are bogons, or >= `xff_rotate` distinct ones | 2 | `bogon`, `rotating` |
| `sni_mismatch` | structure | `sni_mismatch > 0` | 3 | — |
| `origin_bypass` | structure | origin-direct requests to a site that `profiles.fronted(site)` | 3 | site |
| `unusual_method` | structure | any method in `UNUSUAL_METHODS` | 2 | methods |
| `tls_downgrade` | structure | `old_tls > 0` or `http10_browser > 0` | 1 | `tls1.0`, `http1.0` |
| `cache_bust` | structure | AFD MISS share of the requests the cache judged (HIT/MISS kinds; blocked `N/A` and `CONFIG_NOCACHE` left out) >= `cache_bust_ratio`, >= `cache_bust_min` judged requests, and query-key sets / requests >= `cache_bust_qkey_ratio` | 2 | — |
| `payload_pattern` | structure | `payload:` flags on requests **without** a WAF verdict (APIM, App Service, AFD without WAF) | 2; 3 if any such request got a 2xx or 5xx | payload kinds |
| `distributed_scan` | pace | net kind, `distributed.mode == "scan"` | 3 | — |
| `distributed_stuffing` | pace | net kind, `distributed.mode == "stuffing"` | 3 | — |
| `waf_then_success` | structure | `waf_then_success` non-empty | 3 | — |
| `threat_intel_ip` | structure | `threat` non-empty | 3 | — |
| `agentic_tempo` | pace | `routes_window >= agentic_routes`, `think_p50 <= agentic_think_s` and `static_requests / requests <= agentic_static_max` (section 13.8). Not for kinds net/origin | 3 | `subsecond`, `nostatic`, `api` |
| `adaptive_mutation` | structure | `mutation_routes >= mutation_min_routes` and `moved_on >= 1` | 2; 3 if `mutation_through > 0` | `methods`, `encoding`, `moved_on`, `through` |
| `stage_progression` | structure | >= 3 stages present including `exploit` or `post`, `stage_order_ok`, first recon to last first-stage within `stage_window` | 3 | stage names, `fast` (recon → exploit < 600 s) |
| `aspnet_probe` | structure | >= `aspnet_min_routes` distinct ASP.NET-indicator routes, or `aspnet["tilde"] >= tilde_min`, or `viewstate_500 > 0` | 2; 3 if `viewstate_ok_after_500 > 0` or a `sensitive_ok` route is in an `aspnet_*` family | kinds |
| `agent_ua` | structure | `agent_ua` non-empty (a `cfg.agent_uas` entry in a raw user agent) | 3 | the matched entries |

Texts are short, plain, and carry the numbers, following entraprint:
`"404 on 312 distinct paths (85% of 400 requests): forced browsing"`,
`"Sensitive paths probed: git, env, wordpress (+3 more); /.git/config answered 200"`.

### 10.4 Features and text

`features` (stable keys; the analyst and the UI read them): `requests`, `duration_s`,
`distinct_routes`, `distinct_hosts`, `ok_ratio`, `s4xx`, `s404`, `s401_403`, `s429`, `s5xx`,
`waf_matched`, `waf_blocked`, `bytes_in`, `bytes_out`, `burst_routes`, `tempo`, `top_routes`
(<= 8 strings `"GET /orders/{id} x600"`), `ua_families`, `categories`, `ips`, `nets`,
`history_sessions`, `targets` (net only), and from section 13.2: `timing` (shape), `think_p50`,
`period_s`, `jitter_s`, `routes_window`, `motifs` (top 3 class motifs), `step_head`, `stages`
(`{stage: offset_s}` from the session start), `mutation_examples`.

Text: `"Key Signals: <signal texts joined by ' | '> . Session Summary: <Kind> <display> active from
<YYYY-mm-dd HH:MM UTC> for <n>s. <requests> requests to <hosts> (<top routes>). Status <classes>.
WAF <matched>/<blocked>. <UA families>. Sent <bytes_in>, received <bytes_out>. Sequence
<step_head> (<timing shape>[, period <p>s ± <j>s])[. Stages <stage> +<s>s, ...]."` The text feeds
the analyst only; the vector comes from the tokens.

---

## 11. Tokens, embedding and the vector store

### 11.1 Tokens (`fingerprint.py`)

Weighted bag, accumulated with `+=` in a fixed order (signals in sorted order, then the rest).
Counts in weights are **quantised** with `qn(x) = 2**int(log2(x + 1)) - 1`, the largest
`2**j - 1 <= x` (1 → 1, 2 → 1, 3 → 3, 10 → 7, 100 → 63), so sessions that differ only by a few
requests get identical vectors, which the store collapses (section 2.5). The shape of each
weight is unchanged.

| Token | Weight |
|---|---|
| `sig:<kind>` | w = `SEVERITY_WEIGHT[severity]` |
| `pillar:<pillar>` | w/2 per signal |
| `sig:<kind>:<tag>` | w/2, first 10 tags |
| `kind:<kind>` | 2.0 |
| `route:<METHOD> <route>` | 1 + log1p(qn(requests)), non-static edges, top 30 by requests (ties: route) |
| `host:<host>` | 0.5 + 0.5·log1p(qn(requests)) |
| `api:<apiId>` | 1.0; `op:<api>/<operation>` 0.5 + 0.5·log1p(qn(requests)) |
| `status:<class>` | 0.5 per class present |
| `err:<reason>` | 0.5 + 0.5·log1p(qn(count)) |
| `waf:<group>` | 2.0; `waf:rule:<id>` 0.5; `waf:mode:<mode>` 0.5 |
| `bot:<class>` | 1.0 |
| `ua:<family>` | 1.0; `scripted` 1.0 if any scripted family |
| `ja4:<ja4>` | 1.0 |
| `country:<cc>` | 1.0; `asn:<n>` 0.5 |
| `ip:<addr>` | 0.15 each, first 10 by count; kinds key, user and net only (for kind ip the address *is* the entity, and the token would only make every client's vector unique) |
| `qkeys:<k1,k2,...>` | 0.3 per edge with query keys, top 10 edges |
| `cat:<category>` | 0.5 |
| `motif:<class motif>` | 0.5 each, top 3 class motifs not in the hard motif stop set (`R`, `R+`, `F`) |
| `timing:<shape>` | 0.5 (section 13.2) |
| `stage:<stage>` | 0.5 per stage present, when two or more stages are present |
| `aspnet:<kind>` | 1.0 per kind present |
| `static` | 0.3 if any static edge |
| buckets `b:req:`, `b:routes:`, `b:404:`, `b:4xx:`, `b:5xx:`, `b:waf:`, `b:out:`, `b:burst:` | 1.0 each, value = `str(int(log2(x + 1)))` (`b:out` uses bytes_out / 10 000) |

The weights are a fixed function of the aggregate, so tokens can be computed in any process.
Pattern ids and archetype ids are **never** tokens: the vector describes behaviour only, so
editing the pattern library or refitting archetypes never invalidates a store (section 13).
`fingerprint.tokens_of(agg, signals)` is separate from the text so the FPRINT pass never
builds text it does not need.

Signal tokens dominate the direction: everyday churn (a new IP, one more page) barely moves the
vector, while a new signal moves it a lot. That is the token-space form of PLoB's "Key Signals
first".

### 11.2 Stop-list

Near-universal tokens make posting lists explode (fortiprint's stress run found posting lists of
200k entries for hot dimensions) and add nothing to similarity. Two layers:

* **Hard stop-list** (`fingerprint.STOP_TOKENS`): `status:2xx`, `status:3xx`, `route:GET /`,
  `static`, `cat:afd`, `b:404:0`, `b:4xx:0`, `b:5xx:0`, `b:waf:0`, `b:burst:0`.
* **Learned stop-list**: at `build_baseline`, when the baseline has >= `stop_min_sessions`
  sessions, every token present in more than `stop_df` of the baseline fingerprints is stopped,
  except tokens starting `sig:`, `pillar:`, `kind:`, `waf:` or `bot:`. It is stored in the state
  (`stop_tokens`, sorted) and frozen: `extend_baseline` and `detect` use it unchanged, so
  baseline and live vectors stay comparable. At scale the document frequencies are counted per
  partition by the FPRINT pass (a `Counter` of token → sessions; tokens of one session counted
  once) and added up in the parent, so learning the stop-list costs one dict merge, not a second
  pass over the fingerprints.

The stop-list is what keeps detection fast: the cost of scoring a query is the total posting
length of its columns (section 2.5), and a token in half the sessions would put half the store
in every query's postings. `store.stats()` reports the ten longest posting lists so an operator
can see whether `stop_df` should be lowered for an estate.

Fingerprints keep all tokens (they are evidence); the embedder applies the stop-list.

### 11.3 `vectors.py` and `embed.py`

```python
# vectors.py
NUMPY: bool                       # numpy importable and WEBPRINT_PURE != "1"
SparseRow = dict[int, float]      # column → float32-rounded value, L2-normalised
def f32(x: float) -> float        # round to float32 (struct pack/unpack)
def normalise(row: dict[int, float]) -> SparseRow      # L2 (fsum), zero row stays empty, f32 values
def dot(a: SparseRow, b: SparseRow) -> float
    # products of the float32 values in float64, summed in ascending column order, then f32:
    # exactly what the bincount scoring of section 2.5 does, so the pure and NumPy paths agree
    # bit for bit
def percentile(values: Sequence[float], p: float) -> float   # linear, matches numpy.percentile
def write_npy(path: Path, values: Sequence, dtype: str) -> None   # '<i8' | '<i4' | '<f4', 1-D,
def read_npy(path: Path) -> tuple[list, str]                       #   numpy-free (entraprint)

# embed.py
def token_hash(token: str) -> int     # entraprint verbatim: FNV-1a 32 over UTF-8, then fmix32;
                                      #   lru_cache(1 << 18): tokens repeat across sessions
class HashingEmbedder:
    name = "hashing"
    def __init__(self, dim: int = 2048, stop: Iterable[str] = ()) -> None
    def embed_one(self, tokens: dict[str, float]) -> SparseRow
        """Tokens in sorted order, minus STOP_TOKENS and `stop`; slot = h % dim,
        sign = +1 if h >> 31 else -1; summed in float64, then normalise()."""
    def embed(self, fps: Sequence[Fingerprint]) -> list[SparseRow]
    def embed_csr(self, token_bags: Iterable[dict[str, float]]
                  ) -> tuple["np.ndarray", "np.ndarray", "np.ndarray"]
        """(indptr int64, indices int32, data float32) for a block of sessions, rows identical
        to embed_one's; used by the FPRINT/EMBED passes so rows go to disk without dicts.
        NumPy arrays; array.array('q'/'i'/'f') of the same values on the pure path."""
```

Identical tokens give identical vectors in Python and in fortiprint's JavaScript hash, so the
Phase-2 UI can embed on its own if it ever needs to.

### 11.4 `store.py`

Exact sparse cosine search, porting the features of fortiprint's JavaScript `SparseVectorStore`
into Python and laying it out for millions of rows (section 2.5). A web session has about 40-80
non-zeros out of 2048, so a dense matrix wastes memory (8 KB a session) and a dense `V @ V.T` is
not viable (40 GB at 100k sessions). Search stays **exact**: every speed-up (duplicate collapse,
blocking, segments, parallel query blocks) returns the scores a brute-force loop over `dot`
would.

```python
Hit = tuple[float, dict]        # (score, meta)

class Segment:
    """Immutable block of up to cfg.segment_rows rows: CSR (indptr int64, indices int32, data
    float32) of the *unique* vectors, the inverted index (col_ptr int64, col_rows int32, col_data
    float32), `members` (uint32 offsets into the row columns, first 8 rows of each unique vector
    in age order) and `mult` (uint32). Opened from .npy files with mmap_mode='r'."""
    def score_block(self, q_indptr, q_indices, q_data) -> "np.ndarray"
        """float64 scores (B x unique rows) by one bincount over the block's gathered postings,
        added in ascending column order (section 2.5)."""

class SparseStore:
    """A list of segments plus columnar row metadata (start float64, entity int32 into an
    entity table, kind uint8, signals uint64 bit set, max_severity uint8, alive bool, segment
    and unique-vector index). With NumPy, scoring is the blocked bincount of section 2.5; without
    NumPy, the same sums in dicts (small stores). Both round scores to float32 and give identical
    results. Ties go to the older row. Rows sharing no column with the query score 0.0 and are
    used to fill k when needed (they outrank negative overlaps, as in entraprint). New rows go
    into an open in-memory tail segment that is sealed at segment_rows or at save."""
    def __init__(self, dim: int = 2048) -> None
    dim: int
    def meta(self, i: int) -> dict   # session_id, entity, display, kind, start, signals[], alive
                                     #   (built on demand from the columns)
    def __len__(self) -> int                         # alive rows
    def add(self, rows: Sequence[SparseRow], metas: Sequence[dict]) -> None
        """Upsert by meta['session_id']: an existing row is soft-deleted and the new one appended."""
    def remove(self, session_ids: Iterable[str]) -> int
    def search(self, q: SparseRow, k: int = 5, *, exclude_entity: str | None = None,
               only_entity: str | None = None, exclude_ids: frozenset[str] = frozenset()) -> list[Hit]
    def search_with_own(self, q: SparseRow, k: int, entity: str, *,
                        exclude_ids: frozenset[str] = frozenset()) -> tuple[list[Hit], Hit | None]
        """One pass: top-k over all rows plus the best row of `entity` (fortiprint searchWithOwn)."""
    def range(self, q: SparseRow, min_score: float, *, exclude_entity: str | None = None,
              exclude_ids: frozenset[str] = frozenset()) -> list[Hit]
        """Every alive row scoring >= min_score (min_score > 0, so zero-overlap rows never match),
        sorted by (-score, row)."""
    def loo(self, rows: Sequence[int]) -> list[float]
        """For each given row index: best score among the *other* alive rows (0.0 if all others
        share no column; -inf if it is the only row)."""
    def search_many(self, q: "CSR", k: int, entities: Sequence[str], own_ids: Sequence[int | None],
                    *, pool=None) -> "BatchHits"
        """The bulk form used by detect and tune: for every query row, the top-k hits, the best
        same-entity hit, with its own row (own_ids) excluded. Query blocks are fanned out to the
        pool when given; results are placed by query index. Equal to calling search_with_own per
        row (tested)."""
    def range_many(self, q: "CSR", min_score: float) -> list[tuple[int, int, float]]
        """(query, row, score) pairs with score >= min_score: the cluster linking pass."""
    def row(self, i: int) -> SparseRow
    def compact(self) -> None
        """Merge segments, drop dead rows, re-collapse duplicates. Run by save() when there are
        more than max_segments segments or more than 20% of rows are dead."""
    def stats(self) -> dict          # {"rows", "alive", "unique", "nnz", "dim", "entities",
                                     #  "segments", "longest_postings": [[col, length] x 10]}
    def save(self, directory: Path) -> None
        """vectors/segNNNN/{indptr,indices,data,col_ptr,col_rows,col_data,members,mult}.npy,
        vectors/rows_{start,entity,kind,signals,maxsev,alive,seg,uniq}.npy, vectors/entities.json.gz
        (entity → display). Sealed segments already on disk are hard-linked from the previous
        state version instead of rewritten, so saving after a small extend costs the new
        segment only."""
    @classmethod
    def load(cls, directory: Path) -> "SparseStore"  # memory-mapped
``` There is no Milvus store (both siblings' `MilvusStore` built filters by
string concatenation; it is left out rather than copied).

---

## 12. Detection, state and tuning (`engine.py`)

### 12.1 From input to aggregates

The engine never holds all requests, and at scale not all aggregates either. Batch input
becomes an `AggRun`: the spilled, partitioned aggregates of section 2.3 plus the parent's merged
projections. Small inputs (tests, a few files) use the same plan with `workers=1` and in-memory
runs, so there is no separate small-input code path to drift.

```python
@dataclass
class AggRun:
    """Result of MAP + JOIN + REDUCE (section 2.3). Owns its spill directory (a context
    manager; closing removes it)."""
    cfg: Config
    parts: list[Path]            # per-partition aggregate spills, each sorted by (start, entity)
    sessions: int ; requests: int
    window: tuple[float, float] | None
    parse_stats: Counter
    marks: dict[str, dict]       # session_id → {"distributed": ...} from the parent's pass
    blocks: BlockIndex
    batch: BatchStats
    first_use: FirstUse          # only when built for a baseline
    site_via: dict[str, list[int]]
    def __iter__(self) -> Iterator[SessionAgg]   # k-way merge of the parts by (start, entity),
                                                 #   marks applied; for export/show/tests
    def close(self) -> None

def aggs_from_paths(paths: Sequence[str | Path], cfg: Config, *, purpose: str = "detect",
                    prog: Progress | None = None, pool=None) -> AggRun
    """Log files, or aggregate files written by `export`, sniffed by the "webprint_aggs" key in
    the first 4 KB. Aggregate files skip MAP/JOIN/REDUCE: their sessions are read streaming and
    routed to the partitions by group. Mixed input is allowed. purpose "baseline" also collects
    the first-use and site_via projections."""
def aggs_from_records(records: Iterable[dict], cfg: Config, *, purpose: str = "detect") -> AggRun
    # in memory, workers=1: tests and LivePipeline's small polls
def requests_from_records(records: Iterable[dict], cfg: Config,
                          stats: Counter | None = None) -> list[WebRequest]
    # small inputs only (tests): parse + correlate() + enrich
```

**Aggregate files** (`export`) are gzip JSONL when the name ends in `.gz` (plain JSONL
otherwise): the first line is `{"webprint_aggs": 2, "config": {...}}`, then one `SessionAgg`
`to_dict()` per line in `(start, entity)` order, written with `dumps_compact`. They are written
and read as streams. The older single-object form (`{"webprint_aggs": 1, "config": {...},
"sessions": [...]}`) is still read, for small files.

### 12.2 State

```python
@dataclass
class State:
    cfg: Config
    profiles: ProfileStore
    store: SparseStore
    stop_tokens: list[str] = field(default_factory=list)
    patterns: PatternState | None = None   # section 13.10; None until a baseline creates it
    version: int = 0                 # bumped by every save
    reported_until: float = 0.0      # watch: sessions ending at or before this were reported
    @property
    def embedder(self) -> HashingEmbedder           # HashingEmbedder(store.dim, stop_tokens), cached
    def save(self, d: Path) -> int
    @classmethod
    def load(cls, d: Path) -> "State"
```

Directory layout (fixes entraprint's non-atomic `save_state`):

```
state/
  CURRENT              "v0003\n"
  v0003/
    state.json         {"webprint": "0.1.0", "format": 2, "version": 3, "config": {...},
                        "embedder": "hashing-2048", "fingerprints": "in-order",
                        "stop_tokens": [...], "reported_until": 0.0, "saved_at": "<ISO UTC>"}
    profiles/          vocab.json.gz, p00.jsonl.gz ... p63.jsonl.gz, site_via.json,
                       popularity_{route,ua,ja4}_{keys.json.gz,indptr.npy,hashes.npy},
                       popularity_cms.npy                                    (section 9)
    vectors/           seg0000/ ... (CSR, CSC, members, mult .npy), rows_*.npy (with the
                       pattern and archetype columns), entities.json.gz       (section 11.4)
    patterns/          library, prototypes, centroids, archetype populations, motif count-min,
                       campaigns, extras profile                              (section 13.10)
  v0002/ ...           the two previous versions are kept; older ones are deleted
```

Every array is a plain `.npy` (memory-mapped on load, never pickled); every text file is
written in a sorted, deterministic order with `dumps_compact`, so two saves of the same state
are byte-identical apart from `saved_at`. Sealed segments and unchanged profile shards are hard
links to the previous version's files (a copy where links are not supported), so a save after a
small `extend` or `--learn` writes only what changed.

`save` writes `vNNNN.tmp/`, fsyncs every new file, renames it to `vNNNN/`, writes `CURRENT.tmp` and
`os.replace`s it onto `CURRENT`, then prunes. A crash leaves either the old or the new version
current, never a mix. N is one past the highest of CURRENT's version, the state's own version
and every `vNNNN/` on disk, so an orphan left by a crash between the rename and the CURRENT
update is skipped (and later pruned) rather than making every following save fail. `load` reads `CURRENT`; a missing `CURRENT` is an error naming the
directory.

### 12.3 Baseline

```python
def fingerprint_in_order(aggs: Iterable[SessionAgg], profiles: ProfileStore, cfg: Config,
                         prog: Progress | None = None) -> Iterator[Fingerprint]
    """entraprint's rule: sorted by (start, entity), each against the history before it, then
    profiles.update(agg). Without this, baseline sessions lose their novelty signals and ordinary
    novelty (a client's first visit, a partner's new operation) has no neighbour. This is the
    sequential reference; the parallel FPRINT pass reproduces it exactly with per-partition
    running profiles and the FirstUse table (section 2.3.5)."""

def build_baseline(run: AggRun, cfg: Config, prog: Progress | None = None, pool=None) -> State
    """FPRINT (in order) → learn stop_tokens from the merged document frequencies (11.2) →
    EMBED → store segments in (start, entity) order; merge partition profiles;
    profiles.evict(newest end). Then the pattern state (section 13): library match of every
    baseline session (with declared prototypes) → learned prototypes → archetype fit on the
    hashed sample → assignment, labels and per-day populations → motif count-min and the
    common-motif stop set → baseline campaigns (linked day by day in (start, entity) order) →
    the extras profile from any extra-source records in the baseline input."""

def extend_baseline(state: State, run: AggRun, prog: Progress | None = None, pool=None) -> int
    """Sessions whose session_id the store already holds are skipped. In order against the
    existing profiles (FirstUse counts on top of the stored popularity). Appends one segment;
    nothing is rebuilt (archetypes are assigned, not refitted; `webprint patterns refit` refits).
    Returns the number added."""
```

`site_via` is learned from the whole baseline before fingerprinting (one pass over the
projections), so `fronted()` gives the same answer for every baseline session. This differs from
a strict as-of reading only for sessions early in the baseline, and makes `origin_bypass`
consistent between the first and last day of a baseline.

### 12.4 `detect`

```python
def detect(run: AggRun | Iterable[SessionAgg], state: State, *, learn: bool = False,
           detail: bool = False, detail_out: Path | None = None,
           pattern_readonly: bool = False,
           prog: Progress | None = None, pool=None) -> dict
```

The steps below are the definition. At scale they run as section 2.3.5 and 2.5 describe: steps
1-2 in the FPRINT pass per partition, step 3 as `store.search_many` over query blocks in the
pool, steps 4-7 in the parent on compact arrays (one row of `nn_score`, `nn_row`, `own_score`,
signal bits and max severity per session), and fingerprints, edges and features are read back
from the spills **only for the sessions that are reported**.

1. `batch = run.batch` (or `BatchStats.from_aggs(aggs)` for a plain iterable); fingerprint every
   session against the baseline profiles (no in-batch profile updates), in `(start, entity)`
   order.
2. Embed with `state.embedder`.
3. For each session: `store.search_with_own(q, k=3 (5 with detail), entity,
   exclude_ids={session_id})`. Excluding its own `session_id` fixes entraprint's self-match bug
   when a live file overlaps the baseline. `nn_score` = best score (`-1.0` for an empty store),
   `own_history_score` = best same-entity score or `None`. Identical live vectors are scored
   once (a hash of the row's bytes) and the result is shared, except for self-exclusion, which
   is applied per session.
4. **OUTLIER** if `nn_score < outlier_threshold`.
4b. **Patterns** (section 13, each layer only if `cfg.layer(...)`): every session's
   `matched_patterns` (FPRINT) and prototype scores and archetype (EMBED); motif mining per
   shard; archetype populations, drift, emerging and vanished; campaign candidates, linking
   against the pattern state, and the kill chain with the run's qualifying extra-source
   episodes. A session whose top match is attack-family with `score >= pattern_flag_score` and
   confidence high gets type **PATTERN**; with `flag_campaigns`, a session in a campaign that
   spans 2 or more days or `campaign_min_keys` networks and has an attack pattern gets type
   **CAMPAIGN** (section 13.7).
5. **CLUSTER.** A session is eligible when (not `cluster_require_signals` or it has a signal of
   severity >= 2 other than `new_client`) and (`nn_score < cluster_max_nn`, or it carries a
   severity-3 signal: a near-exact baseline match does not clear a session whose baseline
   neighbour may itself be the attack, such as scenario 13's kit returning from baseline day 8). Only eligible sessions
   are searched (at most `cluster_max_candidates`, section 2.5). The eligible vectors go into a
   temporary `SparseStore`; `live.range_many(Q, cluster_threshold)` gives every link; pairs of **different entities** are joined with
   union-find (path halving; the root is the smaller index, so ids are stable). A group is a
   cluster when its members span >= `cluster_min_entities` distinct **cluster keys**:
   `cluster_key(entity)` is the /24 (/64) for `ip:` (also with `|ua`), and the entity itself for
   key/user/net/origin. One bot rotating addresses inside a /24 therefore counts once.
   Clusters are numbered `C1, C2, ...` by their earliest member's `(start, entity)`.
   **Star statistics** (no all-pairs work on 1000-member botnets): the centre is the member with
   most links (ties: earliest start, then session_id); `min_similarity`/`max_similarity` are over
   members' similarity to the centre; each member's `cluster_score` is its similarity to the
   centre (the centre's is its best link).
6. **Suppression.** Anomalies of sessions with `known_scanner` get `suppressed = "known scanner"`.
   They stay in the report, are triaged as benign by the heuristic analyst, and do not count for
   the exit code.
7. **Related sessions.** For every anomaly, `related` lists the session_ids of other *anomalous*
   sessions whose entity is in its `peers` or whose `peers` contain its entity (the key session
   and the IP that used it; the IP and its net: copy), sorted.
8. `learn=True`: unflagged sessions go to `extend_baseline`; flagged ones never do.
9. **Caps.** When more than `report_max_anomalies` sessions are flagged, the heuristic risk of
   all of them is computed (cheap), and the report keeps the highest by `(-risk, start, entity)`;
   `anomalies_truncated` gives the number left out. `detail=True` writes the per-session
   `results` (section 14) as JSONL to `detail_out` (streamed, in `(start, entity)` order)
   instead of into the report when there are more than 10 000 sessions.

`detect` never changes the profiles or the vector store unless `learn=True`. It does update the
**pattern state** (campaigns, archetype day populations) and saves it as a new state version in
which only `patterns/` changed, unless `pattern_readonly=True` (`--pattern-readonly`); the update
is idempotent (section 13.10), so re-running a detect leaves state and report unchanged. Its memory is the store's mapped pages, the
per-session arrays above (about 64 bytes a session), one score block per worker, and the
reported anomalies.

```python
def cluster_key(entity: str, cfg: Config) -> str
def tune(state: State, outlier_pct: float = 0.5, margin: float = 0.02,
         prog: Progress | None = None) -> dict
```

### 12.5 `tune`

Sampled leave-one-out, after fortiprint's `maxQueries` idea: with N alive rows, the query rows
are all rows when `N <= tune_max_queries`, else `random.Random(cfg.seed).sample(range(N),
tune_max_queries)` sorted. `loo = store.loo(rows)` (infinite values dropped), computed with
the blocked scoring of section 2.5 and fanned out to the pool; `tune` therefore costs at most
`tune_max_queries` queries whatever the store size, and never builds an N x N matrix.
`suggested_outlier_threshold = round(clamp(percentile(loo, outlier_pct) - margin, 0.5, 0.99), 4)`.
Needs >= 10 rows, else `ValueError`. Returns:

```json
{"sessions": 1234, "queries": 1234, "sampled": false,
 "loo_p0_5": 0.83, "loo_p1": 0.86, "loo_p5": 0.93, "loo_p50": 0.99,
 "suggested_outlier_threshold": 0.81, "suggested_cluster_threshold": null,
 "note": "cluster threshold is not tuned: benign cross-client similarity sits near 1.0; the signal requirement and cluster_max_nn gate clusters instead"}
```

### 12.6 Streaming (`LivePipeline`)

```python
class LivePipeline:
    """consume → parse → Correlator → StreamingSessionizer(SessionAcc) → detect on closed
    sessions. With workers > 1 the stages run as the StreamTopology of section 2.7 (join shards
    and entity shards in their own processes); feed/poll/close behave the same."""
    def __init__(self, state: State, *, analyst: str = "heuristic", model: str | None = None,
                 learn: bool = False, workers: int = 1) -> None
    def feed(self, records: Iterable[dict]) -> int      # records parsed (after dedup)
    def poll(self) -> dict | None
        """Aggregate the sessions closed since the last poll, run detect + analyse_all on them;
        None when nothing closed. Cluster and distributed marks only see sessions closed in the
        same poll (known gap, section 21). Patterns run per poll too; campaigns and archetype
        populations accumulate in the pattern state across polls (saved every poll unless
        read-only), and extra-source episodes are joined when they close, so a kill chain can
        complete over several polls."""
    def close(self) -> dict | None                      # flush everything, final poll
```

---

As built (engine, store, parallel, fingerprint, cli, bench):

- The plan joins in two phases: b-facts (APIM backend facts) are attached after the T-JOIN, not
  in it; b-join patches enter REDUCE as rank 0.
- Baseline FPRINT runs per partition, reading as-of popularity from FirstUse. The stored popularity
  tables are rebuilt from FirstUse, so state does not depend on worker or partition count.
  `extend_baseline` is sequential. Detect's FPRINT pool needs fork and runs in-process elsewhere;
  the `search_many` pool needs a saved store (`store.path`).
- Store files: per-segment `row_uniq` plus `meta.json`; no `rows_seg`/`uniq` columns; a
  `sid_override` column keeps sids that do not follow `entity@%Y%m%dT%H%M%SZ`.
- `features` gains `top_hosts` and `status_classes`. `BatchStats.from_aggs` takes `cap` (default 64).
  `payload_pattern` is approximated: it fires when payloads exist and either no WAF action was taken
  or the category is apim/app (sev 3 if a 5xx follows the attack).
- MAP skips extras (counted in stats `extras_skipped`). The pattern layers of section 13 are not
  wired into detect yet: only hooks exist (State loads PatternState when `patterns.py` exists;
  `timing_shape` defers to `motifs.timing_shape`, resolved once per process).
- CLI: the config flag `--entity` is `--entity-mode`, because show/export/graph use `--entity`
  as a filter; `--entity` remains an alias on baseline, detect and watch.

## 13. Pattern identification (`patterns.py`, `motifs.py`, `archetypes.py`, `campaigns.py`, `sketch.py`, `extras.py`)

PLoB finds what is *different*. Pattern identification says *what it is*, finds behaviour that is
new across many clients at once, and ties the pieces of one actor's work together across
entities, networks, days and log sources. It has five layers, all built on the aggregates,
fingerprints and vectors that already exist, and all of them streaming, sketched or sparse (no
N x N anywhere):

| Layer | Question | Module | Runs over |
|---|---|---|---|
| Sequences and timing | In what order, at what rhythm, with what retries, through which attack stages? | `motifs.py` (in `SessionAcc`) | every request, O(1) each |
| Known-pattern library | Which named behaviour is this session (vulnerability scanner, partner cron, adaptive automated attack)? | `patterns.py` | **every** session |
| Archetypes | What kinds of behaviour does the estate have, which are new today, which have gone? | `archetypes.py` | **every** session vector |
| Motif mining | Which request sequences are shared by many unrelated clients, and which are new? | `motifs.py`, `sketch.py` | every session's top motifs |
| Campaigns and kill chain | Which sessions, on which days, from which networks, are one operation; did it reach the cloud control plane? | `campaigns.py`, `extras.py` | attack-pattern sessions and anomalies, plus optional Defender / Key Vault / Entra / Graph records |

Pattern identification adds two anomaly types to OUTLIER and CLUSTER (section 12.4):
**PATTERN** (a high-confidence attack-family library match) and **CAMPAIGN** (a session of a
campaign that spans days or networks). They catch what nearest-neighbour detection cannot: a
scanner that came back every day of the baseline is *normal* to the vector store, because its
earlier visits are in it, but it is still a scanner and still the same campaign.

**What this section never changes.** The vector of a session does not depend on the library:
pattern ids are never tokens (section 11.1), so editing the library never invalidates a store.
Patterns, archetypes and campaigns are read-only views over the evidence, plus a small pattern
state (13.10) that grows across runs.

### 13.1 Where it runs

```
REDUCE   SessionAcc.add also feeds MotifAcc (step symbols, motifs, gap histograms, retries,
         stages): integer work only, no strings                                     (13.2)
FPRINT   fingerprint ─► PatternView (one flat feature vector + bit sets) ─► match the library
         (gated, compiled predicates)                                               (13.4)
         ─► motif observations to MOTIF_SHARDS spill runs; campaign signatures for attack
            matches and anomalies (a compact tuple each)                            (13.6, 13.7)
EMBED    rows ─► prototype scores and archetype assignment: two tiny Segments scored with the
         store's blocked bincount (13.4, 13.5); archetype day counters (HyperLogLog)
PARENT   baseline: fit archetypes (mini-batch spherical k-means on a hashed sample), learn
         prototypes, motif count-min, common-motif stop set, baseline campaigns
         detect: drift / emerging / vanished, motif heavy hitters per shard, campaign linking
         (union-find over signature keys), kill-chain join with extra-source episodes  (13.9)
X-REDUCE extra-source records (Defender, Key Vault, Entra, Graph) ─► per-key episodes;
         only qualifying episodes go to the parent                                   (13.9)
```

Everything a pattern layer reads per session is already in `SessionAgg` (section 8.2) or the
`Fingerprint`, so pattern identification also works on aggregate files from `export` and on
aggregates produced upstream (ADX). Everything it writes is in the report (section 14) and in
`state/vNNNN/patterns/` (13.10).

### 13.2 Sequences, timing, retries and stages (`motifs.py`)

These are accumulated in `REDUCE` by a `MotifAcc` held in a `SessionAcc` slot (section 2.2), so
they cost one more O(1) step per request and survive into `SessionAgg` as bounded summaries.

**Step symbols.** Each request maps to one symbol from a fixed alphabet, chosen by the first rule
that matches (the table is `STEP_SYMBOLS` in `config.py`; `motifs.step_symbol(r)` is a lookup in a
table prebuilt over `(flags & STEP_MASK, status class, WAF state)`, so it does no string work):

| Sym | Meaning | Stage |
|---|---|---|
| `X` | 2xx on a sensitive route (`sensitive_ok`) | exploit |
| `U` | 2xx/201 write (POST/PUT/PATCH/MKCOL) to a script route (an upload) | exploit |
| `C` | write to a script route this session uploaded to, or with query key `cmd`/`exec` (a web-shell call) | post |
| `B` | WAF blocked | probe |
| `M` | WAF matched, not blocked | probe (exploit if it got a 2xx/5xx from the origin) |
| `P` | payload marker without a WAF verdict | probe |
| `A` | ASP.NET/IIS indicator (`aspnet:` flag, section 5.3) | recon (GET) / probe (other methods) |
| `S` | sensitive route, not answered 2xx | recon |
| `l` | login attempt that failed (section 8.1 `login_failed` rule) | probe |
| `L` | login attempt that succeeded | — |
| `K` | APIM key or token error | probe |
| `Q` | 429 | — |
| `E` | 5xx or status 0 | exploit when the session has an earlier probe, else — |
| `N` | 404 on a non-static route | recon |
| `D` | other 401/403 | recon |
| `W` | other 2xx write | — |
| `I` | 2xx read of a route with an `{id}`/`{guid}`/`{hex}` | — |
| `R` | any other 2xx/3xx read | — |
| `F` | static asset | not part of sequences (counted only) |

**Collapsing and motifs.** Consecutive equal steps collapse into one with a run mark: `l l l l`
becomes `l+` (run >= 2). The collapsed sequence never has two equal neighbours, so a motif
describes *changes* of behaviour, not volume. Two motif kinds are kept per session:

* **class motifs**: n-grams (`motif_n` = 3) over the collapsed symbol sequence, written
  `"N+>S>X"`. They are site-independent, so they can be compared across entities, sites and
  estates, and are the motif part of campaign signatures.
* **route motifs**: n-grams (`route_motif_n` = 2) over collapsed `METHOD route` steps, written
  `"GET /account/login>POST /account/login+"`. They are site-specific and say concretely what
  happened (`login > token > export`).

A collapsed sequence shorter than n gives one motif, the whole sequence (`"S+"`, `"R>L"`), so a
homogeneous session (a pure 404 sweep, a single polled route) still has a motif.

During `add`, symbols and steps are small integers (a route step is the edge's insertion index,
below `edge_cap` = 2048), an n-gram is one packed `int` (`(s1 << 12 | s2) << 1 | run` and so on),
and the per-session counts are a Space-Saving summary of `motif_session_cap` (32) counters
(section 13.3) — exact for the vast majority of sessions, which have fewer than 32 distinct
n-grams. Strings are built only in `finish()`, for the `motif_top_k` (8) class motifs and the top
4 route motifs by `(-count, motif)`. The first 24 collapsed symbols are kept as `step_head` (the
"shape" of the session's opening, for display and for the browser).

**Timing.** Two histograms, both bounded:

* **Session gap histogram**: 16 log2 buckets of the gaps between consecutive non-static requests
  (bucket 0 < 0.125 s, bucket 15 >= 2 h), plus the exact count of gaps under 1 s. `think_p50` is
  the median read from the histogram by linear interpolation inside its bucket (deterministic,
  no timestamp list).
* **Edge interval histogram** (in `EdgeAcc`): a sparse dict of geometric buckets
  (`b = floor(log(gap / PERIOD_BASE) / log(PERIOD_RATIO))`, base 0.01 s, ratio 1.08, found with
  `bisect` over a precomputed edge table) holding `[n, sum, sumsq]` per bucket, at most 32
  buckets (later new buckets are counted in `ivh_over`). At `finish()` the three adjacent
  buckets with the most gaps are the **mode window**; `period_s` is the mean gap inside it and
  `jitter_s` its standard deviation; gaps in the windows around 2x and 3x the period are
  **missed beats** (a beacon that skipped a tick), and `periodic_share = (mode + missed) /
  gaps`. This is the inter-arrival-histogram form of periodicity detection: it needs no
  timestamps, tolerates missed beats and jitter, and gives period and jitter estimates directly.
  The session's `period_*` fields come from its best edge: the highest `periodic_share x
  log2(n)` among edges with >= `beacon_min` requests (ties: edge order).

The session **timing shape** (`motifs.timing_shape(agg, cfg)`, first match wins): `periodic`
(`periodic_share >= period_min_share`, `jitter_s / period_s <= period_max_jitter`, the edge has
>= `beacon_min` requests); `machine` (`think_p50 < agentic_think_s` and >= 20 requests); `burst`
(`tempo >= 30` or `burst_routes >= 10`); `sparse` (fewer than 1 request per 5 minutes over the
session); `interactive` (`2 s <= think_p50 <= 300 s`); else `steady`.

**Adaptive retries and mutation.** Adaptive automation (ARTEX-like frameworks, and conventional
scanners too) retries a route with variations after a
failure and then move on. `MotifAcc` keeps, per non-static `(host, route)` (at most `edge_cap`
entries): the methods used (a bit mask over a fixed method tuple), a set of **variants** (at
most 64) where a variant is `(query-key tuple, payload bits, double_encoded, bytes_in.bit_length()
// 2)` — the last term stands in for body changes, since bodies are never kept — whether the
previous request on that route **failed** (400, 401, 403, 405, 406, 415, 422, 429, 5xx, status 0
or WAF-blocked; 404 is not a failure here, it is exploration), and `retry_var`: requests whose
previous request on the route failed and whose variant (or method) differs from it. Only
`len()` of the variant set is ever used, so Python's salted `hash` does not affect results. At
`finish()`:

* `mutation_routes`: routes with >= `mutation_variants` (4) variants and >= `mutation_retries` (3)
  `retry_var`;
* `mutation_max`: the most variants on one route;
* `moved_on`: mutation routes whose last request was followed by a request to another route;
* `mutation_through`: mutation routes whose last request got a 2xx or 5xx after a WAF block
  (the tuning worked, or broke the origin);
* `mutation_examples`: up to 5 such routes as `"METHOD|METHOD route (n variants)"`.

**Stages.** Each step symbol has a stage (table above). `MotifAcc` keeps, for `recon`, `probe`,
`exploit` and `post`, the time of the first request in that stage and a count; uploads (`U`)
remember their route (at most 8) so later requests to it count as `post`. `stage_order_ok` is
true when the first-seen times of the stages present are non-decreasing in that order (a
`stage_slack` of 60 s is allowed, since agents run stages concurrently at the edges).
`time_to_stage` gives seconds from the first recon (or first request) to each later stage.

**Machine-speed tempo** (`agentic_tempo`). A third sliding window in `SessionAcc` (beside `burst_window` and
`failure_window`) counts the most distinct non-static routes within `agentic_window` (300 s):
`routes_window`. APIM operations are routes (`api:<api>/<op>`), so hundreds of distinct API
operations in minutes count exactly like hundreds of paths. `static_requests` counts static
fetches (a browser always fetches some; an agent almost never does).

**ASP.NET / IIS indicators** (no product- or CVE-specific rule is invented; these are the generic
indicators): the `aspnet:<kind>` flags of section 5.3 counted per kind, distinct aspnet routes,
and `viewstate_500` — POSTs to a `.aspx` route that carried ViewState (query keys
`__viewstate`/`__eventvalidation`, or a WAF match variable naming `__VIEWSTATE`) and got a 500,
the typical side effect of a deserialization attempt.

```python
STAGES = ("recon", "probe", "exploit", "post")

def step_symbol(r: WebRequest, probed: bool) -> int          # index into STEP_SYMBOLS; table lookup
def motif_text(packed: int, n: int, kind: str, steps: Sequence[str]) -> str
def timing_shape(agg: SessionAgg, cfg: Config) -> str

class MotifAcc:
    """Per-session sequence state (section 2.2 layout). add() is O(1) amortised and does
    integer work only; finish() fills the SessionAgg fields of section 8.2."""
    __slots__ = ("prev", "run", "win", "rwin", "cm", "rm", "head", "gaps", "sub", "last_ts",
                 "routes", "uploads", "stg", "aspnet", "vs500")
    def __init__(self, cfg: Config) -> None             # SessionAcc calls MotifAcc(cfg)
    def add(self, r: WebRequest, edge_no: int, sym: int, ts: float) -> None
    def finish(self, agg: SessionAgg, edges: Sequence[EdgeAcc], cfg: Config) -> None
```

The equivalence tests compare every `MotifAcc` result with a list-based reference built from the
`Session` request list (as `SessionAcc` is tested against `max_*_in_window`).

### 13.3 Sketches (`sketch.py`)

All approximate structures live in one module with no package imports (NumPy optional). Every
hash is seeded and stable across processes (`crc32` of UTF-8 then `fmix32` from `embed.py`'s
recipe, never `hash()`), every tie is broken by key, and every merge is either exact or
documented as order-free:

```python
class SpaceSaving:
    """Bounded heavy hitters (Metwally et al.): at most `capacity` counters; a new key replaces
    the counter with the smallest count (ties: the larger key), inheriting count + 1 and an
    error bound. Exact while the number of distinct keys <= capacity. Weighted add supported.
    top(k) sorted by (-count, key). Not merged across tasks: work is routed so that each key
    is counted in exactly one sketch (MOTIF_SHARDS, 13.6), which keeps results independent of
    --workers and --partitions."""
    def __init__(self, capacity: int) -> None
    def add(self, key, w: int = 1) -> tuple | None     # returns the evicted (key, count) or None
    def top(self, k: int) -> list[tuple[object, int, int]]   # (key, count, error)
    attach: dict                                       # per-counter payload (KMV, examples)

class CountMin:
    """width x depth uint16/uint32 counters (saturating), seeded rows. Only over-estimates.
    Merge = element-wise add (exact, order-free). Moved here from baseline.py (section 2.6)."""
class HyperLogLog:
    """p = 8..14 registers (uint8); add(hash32); merge = element-wise max (order-free and
    idempotent: adding the same session twice changes nothing, which is what makes pattern
    state updates idempotent, 13.10). count() with the standard small-range correction."""
class KMV:
    """k minimum values (k = 32) of 32-bit hashes: a distinct-count estimate that can also
    intersect; merge = union then keep the k smallest (order-free)."""
def top_k_merge(parts: Iterable[list], k: int, key) -> list   # exact top-k under a total order:
                                                               #   associative, used for exemplars
def fixed_sum(rows, scale: int = 1 << 24) -> "np.ndarray"      # float32 values summed as int64
                                                               #   fixed point: exact, order-free
```

### 13.4 The known-pattern library (`patterns.py`)

#### 13.4.1 Definitions

Every pattern is **data**: a `PatternDef` whose fields are plain strings and numbers, so the
library round-trips through JSON (`webprint patterns list --json`), an operator can add or
override patterns with `--patterns FILE`, and the browser app can evaluate the same definitions
(section 22). No pattern is a Python function.

```python
@dataclass(frozen=True)
class Pred:
    what: str              # "sig" | "f" | "ua" | "kind" | "cat" | "motif" | "timing" | "stage"
    arg: str               # sig: kind or "kind:tag"; f: a PATTERN_FEATURES name; ua: a UA class;
                           # kind: "ip,key"; cat: "apim"; motif: regex over class motifs;
                           # timing: a shape (13.2); stage: a STAGES name
    op: str = ">="         # f only: ">=" | "<=" | "=="
    value: float = 1.0     # f: threshold; sig: minimum severity; stage: minimum count
    weight: float = 1.0    # support / against only
    text: str = ""         # explanation, "{v}" is replaced by the observed value

@dataclass(frozen=True)
class PatternDef:
    id: str                          # "vuln_scanner"; lower-case, [a-z0-9_]+
    name: str                        # "Vulnerability scanner"
    family: str                      # "attack" | "abuse" | "benign"
    kinds: tuple[str, ...]           # entity kinds it can describe
    require: tuple[Pred, ...] = ()   # all must hold
    any_of: tuple[Pred, ...] = ()    # at least one must hold (when non-empty)
    support: tuple[Pred, ...] = ()   # weighted evidence for
    against: tuple[Pred, ...] = ()   # weighted evidence against
    motifs: tuple[str, ...] = ()     # class-motif regexes; one match counts as support of weight 1
    timing: str = "any"              # a timing shape; a match counts as support of weight 1
    prototype: tuple[tuple[str, float], ...] = ()   # extra prototype tokens (13.4.3)
    mitre: tuple[str, ...] = ()      # "T1595.002 Active Scanning: Vulnerability Scanning"
    catalogue: tuple[str, ...] = ()  # section 16 ids
    max_confidence: str = "high"     # e.g. "medium" when the logs cannot prove the pattern
    note: str = ""                   # one plain sentence for the report and the analyst
    def to_dict(self) -> dict ; @classmethod
    def from_dict(cls, d: dict) -> "PatternDef"     # validates every field; unknown keys rejected

LIBRARY: tuple[PatternDef, ...]      # the table of 13.4.4, in table order
LIBRARY_VERSION: str                 # sha1 of the canonical JSON of the active library (12 chars)
def load_library(cfg: Config) -> tuple[PatternDef, ...]     # LIBRARY + cfg.pattern_file overrides
```

#### 13.4.2 The view a pattern is evaluated against

`PatternView` is built once per session from the `SessionAgg` and its `Fingerprint`: a flat
`array('d')` of `PATTERN_FEATURES` values (index known at compile time), an `int` bit set of
signal kinds present (bit per `SIGNAL_KINDS` entry) with a parallel max-severity bytes, a set of
`"kind:tag"` strings, a UA-class bit set, the class motifs, the timing shape and the stage
counts. Building it is one pass over the aggregate's counters plus one over its edges (for
`ids_max`, `health_share`, `write_share`).

`PATTERN_FEATURES` (stable names; ratios are over all requests unless said):
`requests`, `duration_s`, `requests_per_min`, `distinct_routes`, `distinct_hosts`, `ok_ratio`,
`r404`, `r4xx`, `r401_403`, `r429`, `r5xx`, `static_share`, `write_share`, `api_share` (APIM
requests), `health_share` (requests to `HEALTH_ROUTES`), `waf_matched`, `waf_blocked`,
`waf_rules`, `bot_good` (requests with a WAF GoodBots row), `burst_routes`, `tempo`,
`routes_window`, `think_p50`, `subsecond_share`, `periodic_share`, `period_s`, `jitter_ratio`,
`login_attempts`, `login_fail_ratio`, `login_ok`, `key_errors`, `token_errors`, `ids_max`,
`ids_monotonic`, `bytes_in`, `bytes_out`, `nets`, `ips`, `ua_families`, `mutation_routes`,
`mutation_max`, `moved_on`, `mutation_through`, `stages`, `stage_order_ok`, `recon_to_exploit_s`,
`aspnet_routes`, `viewstate_500`, `sensitive_routes`, `sensitive_ok`, `xff_spoofed`, `direct`,
`history` (baseline sessions of the entity).

UA classes (from `ua_families`, a session can have several): `browser`, `scripted`, `scanner`,
`goodbot`, `agent` (a `cfg.agent_uas` match, 13.8), `headless` (`headlesschrome`, `playwright`,
`puppeteer`), `app` (a product token family that is none of the others, such as `ContosoShop`),
`monitor` (`MONITOR_UA`), `healthprobe`, `none`.

#### 13.4.3 Matching and scoring

`compile_library(defs, cfg)` turns the definitions into tuples of `(opcode, index, op, value,
weight)` and one **gate** per pattern: the bit sets that at least one of its `require`/`any_of`
predicates needs (a signal bit, a UA-class bit, a kind). A session is tested against a pattern
only if its bits intersect the gate; for a typical browsing session that rejects every attack
pattern with one `&` each. Motif regexes are compiled once.

For a session that passes the gate, with all `require` true and (when given) one `any_of` true:

```
base    = 1
S       = base + Σ weight(support true) + [1 if a motif matches] + [1 if timing matches]
T       = base + Σ weight(all support)  + [1 if motifs]          + [1 if timing != "any"]
A       = Σ weight(against true)
rule    = max(0, S - A) / T
proto   = cosine(session vector, pattern prototype)          (13.4.3, below)
score   = round(0.75 * rule + 0.25 * proto, 3)
```

Matches with `score >= pattern_min_score` (0.5) are kept; the top `pattern_top_k` (3) by
`(-score, family order attack < abuse < benign, id)` go into the session's `matched_patterns`.

**Prototypes.** Each pattern has a prototype vector in the embedding space. Declared prototype:
the tokens `sig:<kind>` (weight 6 for `require`/`any_of` signals, 4 x weight for `support`
signals), `ua:<family>` for UA predicates naming families, plus the `prototype` field, embedded
by the state's embedder (so the stop-list applies). **Learned prototype**: at `build_baseline`,
if at least `proto_min_members` (20) baseline sessions match the pattern with `rule >= 0.8`, the
prototype becomes the normalised mean of their rows, summed with `sketch.fixed_sum` (exact and
independent of partitioning) and stored in the state. All prototypes form one tiny `Segment`
(rows = patterns) scored with the store's blocked bincount in the EMBED pass, so prototype
similarity costs one block per query block, not a loop over patterns.

**Confidence** says how much to trust the match, separately from how well it fits:

* **coverage**: the share of the pattern's predicate weight whose inputs were observable for
  this session. Each feature and signal has the categories it needs (`OBSERVABLE_NEEDS`: WAF
  features need a WAF verdict on at least one request, `login_*` need an AFD or App Service
  login route, JA4 needs a JA4, `nets` beyond /24 needs `[geo]`). An APIM-only session matched
  against a WAF-heavy pattern has low coverage.
* **margin**: score minus the best score of a pattern of another family.
* `high` when `score >= 0.75`, coverage >= 0.8 and margin >= 0.1; `medium` when `score >= 0.6`
  and coverage >= 0.5; else `low`; never above the pattern's `max_confidence`.

**Explanation.** `because`: the texts of the true predicates (require, any_of, then support by
weight), at most 6, with the observed values filled in (`"404 on 85% of 400 requests"`,
`"412 distinct routes within 5 min"`); `against`: the texts of true against-predicates;
`missing`: up to 3 support predicates with the most weight that were false and observable.

```python
@dataclass
class PatternMatch:
    id: str; name: str; family: str
    score: float; rule: float; proto: float
    confidence: str                 # "high" | "medium" | "low"
    coverage: float; margin: float
    because: list[str]; against: list[str]; missing: list[str]
    mitre: list[str]; catalogue: list[str]
    def to_dict(self) -> dict

class Matcher:
    def __init__(self, defs: Sequence[PatternDef], cfg: Config, protos: "Segment | None") -> None
    def view(self, agg: SessionAgg, fp: Fingerprint) -> PatternView
    def match(self, view: PatternView, proto_scores: Sequence[float] | None = None
              ) -> list[PatternMatch]                  # top pattern_top_k, deterministic
    def match_block(self, views: Sequence[PatternView], proto_block: "np.ndarray") -> list[list[PatternMatch]]
```

Every session gets matched, flagged or not; the per-session top match (id as uint16, score as
uint8 x 100) is a store-metadata column, so population counts per pattern cost nothing later.

#### 13.4.4 The library

The authoritative definitions are `patterns.LIBRARY` (about 350 lines). The gist, with weights in
brackets where it matters:

| Id | Family | Kinds | Required (all) / any of | Supported by | Against | Class motifs, timing | MITRE ATT&CK |
|---|---|---|---|---|---|---|---|
| `vuln_scanner` | attack | ip, net | `distinct_routes >= 15`; any of `scanner_ua`, `sensitive_route_probe` | `path_enumeration` [2], `r404 >= 0.5`, `machine_speed_crawl`, `host_sweep`, `waf_attack`, `sensitive_route_probe:success` [2], UA scripted, `bot_manager` | UA goodbot [2], `agentic_tempo` [3] | `N+>S>N+`, `S>N>S` or `S>N+>S`, `M+` (a sweep the WAF matched throughout: the slow daily scanner); any | T1595.002, T1595.003 |
| `forced_browsing` | attack | ip, net | `path_enumeration` | `r404 >= 0.7`, `machine_speed_crawl`, UA scripted, `distinct_routes >= 100` | `scanner_ua` (the scanner pattern wins), `agentic_tempo` [3] | `N+>R>N+`; burst | T1595.003 |
| `secret_harvest` | attack | ip | `sensitive_route_probe:success` | `scanner_ua`, `path_enumeration`, `large_response` | — | `S>X`, `N+>X` | T1552.001, T1595.003 |
| `injection_probing` | attack | ip, key, user | any of `waf_attack:sqli`, `waf_attack:xss`, `waf_attack:lfi`, `waf_attack:rce`, `payload_pattern` | `waf_rule_family_spread` [2], `waf_bypass_success` [2], `backend_errors`, UA scripted, `waf_blocked >= 10` | `agentic_tempo` [3] | `B+>R>B+`, `P+>E`, `M+` (a run a detection-mode WAF only matched) | T1190 |
| `waf_evasion_tuning` | attack | ip | `waf_attack`; any of `adaptive_mutation`, `waf_rule_family_spread` | `waf_bypass_success` [3], `mutation_through >= 1` [2], `adaptive_mutation:encoding`, `waf_blocked >= 10` | `agentic_tempo` [3] | `B+>M>B+`, `B+>M>R`, `B+>E` | T1190 |
| `credential_stuffing` | attack | ip, net | `credential_stuffing` | `login_ok >= 1` [2], `periodic_beacon`, `failure_burst`, UA scripted, UA headless, `bot_manager` | UA browser [1], `static_share >= 0.2` [1] | `R>l+>L`, `l+>L>l+`; periodic or burst | T1110.004 |
| `password_spray` | attack | ip, key, user | `login_attempts >= 3`, `login_attempts <= 30`, `login_fail_ratio >= 0.8` | `failure_burst`, `new_client`, `nets >= 2` | `login_ok >= 1` [1] (a user who got in after a typo) | `l+`; sparse | T1110.003 |
| `distributed_spray` | attack | net | `distributed_stuffing` | `requests <= 5`, sparse timing | — | `l+`; sparse | T1110.003, T1090.002 |
| `distributed_scan` | attack | net | `distributed_scan` | `r404 >= 0.8` | — | — | T1595.003, T1090.002 |
| `bola_enumeration` | attack | ip, key, user | `id_enumeration` | `ids_monotonic` [2], `large_response` [2], `r4xx >= 0.2` | `bot_good >= 1` [3] (a verified crawler reading public pages) | `I+>D>I+`, `I+>N+>I+` | T1119, T1213 |
| `api_key_leak` | attack | key, user | any of `ip_churn_key`, `novel_ua_family`, `novel_network` | `scripted_client` [2], `novel_api_operation` [2], `nets >= 3`, `rare_ua` | `new_client` [2] (a new partner) | — | T1078.004, T1552 |
| `api_key_guessing` | attack | ip, origin, net | `api_key_guessing` | `key_errors >= 50` | — | `K+` | T1110 |
| `token_replay` | attack | key, user | any of `novel_network`, `ip_churn_key` | `token_abuse` [2], `client_switch` [2], `novel_ua_family` [2], `nets >= 2`, `token_errors >= 1` | `new_client` | — ; `max_confidence` medium (tokens are never logged) | T1550.001 |
| `scraping` | abuse | ip, key | `ok_ratio >= 0.8`; any of `machine_speed_crawl`, `ids_max >= 100`, `distinct_routes >= 300` | UA scripted [2], UA headless [2], `static_share <= 0.05`, `large_response` | `bot_good >= 1` [3] (a verified crawler) | `I+>R>I+`; machine or burst | T1119 |
| `l7_flood` | attack | ip, net | any of `request_flood`, `cache_bust` | `r429 >= 0.3`, `tempo >= 500`, `cache_bust`, `requests_per_min >= 30` | — | `Q+>R>Q+`, `R>B+>R>B+` (a WAF rate-limit rule's blocks); any timing | T1499.002 |
| `web_shell_c2` | attack | ip | `periodic_beacon`; any of `rare_route`, `waf_attack:ms-threatintel-webshells`, motif `C` | `rare_route` [2], `write_share >= 0.5`, `waf_bypass_success` | — | `C+`, `U>C+`; periodic | T1505.003, T1071.001 |
| `origin_bypass` | attack | ip | `origin_bypass` | `scripted_client`, `rare_route` | — | — | T1190 (front-tier controls skipped) |
| `xff_spoofing` | attack | ip | `xff_mismatch` | `xff_mismatch:rotating` [2], `xff_mismatch:bogon` | — | — | T1090 |
| `domain_fronting` | attack | ip | `sni_mismatch` | UA scripted | — | — | T1090.004 |
| `aspnet_iis_exploitation` | attack | ip, net | `aspnet_probe` | `viewstate_500 >= 1` [3], `backend_errors` [2], `adaptive_mutation` [2], `waf_attack:rce`, `sensitive_route_probe:success`, motif `U` | `agentic_tempo` [1] (the agentic pattern describes the session) | `A+>B+>E`, `A>N+>A`, `M>E>R` | T1190, T1505.003 |
| `agentic_attack` | attack | ip, key, user | `distinct_routes >= 20`; any of `agentic_tempo`, `adaptive_mutation`, `stage_progression` | see 13.8 | UA goodbot [3], `bot_good >= 1` [2] | `[NSA]+?>[BMPl]+?>[XUEC]`, `B+>M>B+`; machine | T1595.002, T1595.003, T1190, T1110, T1505.003, T1059 |
| `browser_user` | benign | ip | UA browser; `static_share >= 0.1` | interactive timing [2], `ok_ratio >= 0.9`, `r404 <= 0.1`, `requests <= 500` | `path_enumeration` [3], `waf_attack` [2], UA scripted [2] | `R>W>R`; interactive | — |
| `spa_polling` | benign | ip, user | UA browser; periodic timing | `distinct_routes <= 5`, `ok_ratio >= 0.95`, `static_share <= 0.2` | `rare_route` [2], `write_share >= 0.5` [2] | `R+`; periodic | — |
| `mobile_app_sync` | benign | key, user, ip | UA app | `ok_ratio >= 0.9`, `distinct_routes <= 20`, `api_share >= 0.5`, `history >= 3` | `id_enumeration` [3], `ip_churn_key` [2] | `R>I+>R`; steady or periodic | — |
| `partner_cron` | benign | key, ip | periodic timing; any of UA app, UA scripted | `history >= 3` [2], `nets <= 1`, `ok_ratio >= 0.95`, `distinct_routes <= 5` | `novel_ua_family` [2], `novel_network` [2], `ip_churn_key` [3] | `R+`; periodic | — |
| `search_crawler` | benign | ip | UA goodbot | `bot_good >= 1` [2], `ok_ratio >= 0.8`, `static_share <= 0.3` | `path_enumeration` [3], `bot_manager` with tag `bad` [3] | `R+>I+`; burst | — |
| `uptime_monitor` | benign | ip | any of UA monitor, `health_share >= 0.5` | `ok_ratio >= 0.99`, `distinct_routes <= 2` | `distinct_routes >= 10` [2] | `R+`; periodic | — |
| `health_probe` | benign | ip, origin | `health_share >= 0.9`; `distinct_routes <= 3` | UA healthprobe [2], periodic timing | — | `R+`; periodic | — |

Each cell is a list of single predicates (section 13.4.1); a pattern has at most one `any_of`
group, and combinations are expressed as several weighted predicates, never as nested logic, so
the definitions stay data and the browser can evaluate them.

Notes: health probes with a known probe UA are dropped by the parser (section 5.6) and
allow-listed monitors produce no `ip:` session, so `uptime_monitor` and `health_probe` describe
the ones the operator has not allow-listed yet; the report's pattern counts tell them what to
add to `allow_cidrs`. Web logs carry no user name, so `password_spray` and
`credential_stuffing` are told apart by shape only (few attempts slowly vs. many fast); with
the optional Entra sign-in source the campaign layer can add the accounts (13.9).

`test_patterns.py` holds one positive and one near-miss hand-built session per pattern, generated
from a table, and fails if a pattern has no test (as signals do, section 20).

### 13.5 Archetypes: unsupervised pattern discovery (`archetypes.py`)

The library only names what someone thought of. Archetypes group **all** sessions into the
behaviour kinds the estate actually has, with no labels, and watch how their populations change.

**Fit (at `baseline`, or `webprint patterns refit`).** Mini-batch spherical k-means (Sculley's
update with per-centre learning rate 1/count, renormalised to unit length after each batch) over
the session vectors:

1. **Sample.** Rows whose `fmix32(crc32(session_id)) < threshold`, with the threshold chosen for
   about `archetype_sample` (200 000) rows, ordered by that hash value (a deterministic shuffle
   that does not depend on `--workers` or `--partitions`, and does not bias towards one day).
2. **Initialise** with k-means++ over the first `archetype_init` (20 000) sample rows using
   `random.Random(cfg.seed)`; `k = min(archetype_k, max(2, rows // 50))` (48 by default).
3. **Iterate** `archetype_iters` (100) mini-batches of `archetype_batch` (4 096) consecutive
   sample rows, cycling. Scores come from the centroids as a tiny dense `Segment`
   (k x dim float32, 384 KB at k = 48), with the blocked bincount of section 2.5: no BLAS.
4. **Tidy.** Drop empty centres; merge centres with cosine >= `archetype_merge_sim` (0.95), the
   lower id surviving; number them `A01, A02, ...` by size (ties: centre bytes).

Fitting runs in one process (it is small: about 4 x 10^5 sparse row scores) and is therefore
independent of `--workers`. On `refit`, new centres take the id of the old centre they are most
similar to when that similarity is >= 0.8 (greedy, highest similarity first); the rest get new
ids. So ids are stable across refits as long as behaviour is.

**Assignment.** In the EMBED pass every row is scored against the centroid segment; its archetype
is the best centre if the similarity is >= `archetype_min_sim` (0.5), else `-` (unassigned).
Archetype id (uint8) and similarity (uint8 x 100) are store-metadata columns.

**Labels.** Two parts, both exact and independent of partitioning:

* **Distinctive tokens** (class-based TF-IDF): for each archetype a, document frequency `df(t, a)`
  of the tokens of its member fingerprints, counted only for bounded-vocabulary prefixes (`sig:`,
  `pillar:`, `kind:`, `cat:`, `status:`, `err:`, `waf:`, `bot:`, `ua:`, `api:`, `op:`, `motif:`,
  `timing:`, `stage:`, `aspnet:`, `b:`), as integer counters added across partitions. Then
  `ctfidf(t, a) = df(t, a) / n_a * log(1 + n_avg / Σ_a df(t, a))`; the label is the top 6 tokens
  (ties: token), e.g. `sig:periodic_beacon, ua:acmesync, timing:periodic, op:orders/list-orders`.
* **Exemplars**: the 5 members most similar to the centre, by `(-sim, start, entity)` — an exact
  top-k, merged across partitions with `sketch.top_k_merge`. Their top routes and their entities
  name the archetype for a human (`A07 ≈ partner_cron: key:contoso-apim/partner-acme, ...`).
* **Pattern**: the library pattern that is the top match of most members (ties: id), with its
  share.

**Populations.** For every archetype and the unassigned bucket, per UTC day: a HyperLogLog
(p = 12) of session ids and one of cluster keys (section 12.4). Sessions are counted by union, so
re-running a day changes nothing (13.10). Baseline build fills the baseline days; each `detect`
adds its day(s).

**Drift, emerging, vanished** (at `detect`, for the live window; `share_base` is the archetype's
mean daily share over the baseline days, `E = share_base x live sessions x window hours / 24`):

| Status | Rule |
|---|---|
| `drift_up` / `drift_down` | `z = (O - E) / sqrt(E + 1)`, `|z| >= drift_z` (4) and `max(O, E) >= drift_min_sessions` (20) |
| `vanished` | present on >= `vanished_min_days` (5) of the last 7 baseline days, `E >= vanished_min_sessions` (20), `O <= 0.05 E`, and the live window covers >= 20 h (a short window cannot show absence) |
| `emerging` (rare archetype) | present on <= `emerging_max_base_days` (1) baseline days (or `share_base < 1e-4`), and live sessions from >= `emerging_min_entities` (5) distinct cluster keys |
| `emerging` (new behaviour) | see below |
| `stable` | otherwise |

The whole distribution also gets a Jensen-Shannon divergence between the baseline mean and the
live shares (with the unassigned bucket, add-one smoothing): `drift.jsd`.

**New behaviour.** Unassigned live rows, and rows assigned only weakly (similarity below
`emerging_weak_sim`, 0.6: a new client population whose nearest archetype is merely "some
browser" is new behaviour, not a member of that archetype) (at most `emerging_residual_max`, 200 000, chosen by the
same hash rule) are linked with `range_many(Q, emerging_link)` (0.9) and union-find exactly as
CLUSTER does (section 12.4), but **without** the signal requirement: emerging behaviour need not
be hostile. A group whose members span >= `emerging_min_entities` cluster keys and whose centre
is < `archetype_merge_sim` to every archetype is an emerging archetype `E<YYYYMMDD>-<n>`, labelled
by the same c-TF-IDF against the baseline archetypes. Emerging groups are reported, not flagged;
their members are flagged only if they are anomalies anyway. They become archetypes at the next
`refit`.

Why k-means and not MinHash/LSH buckets: search is already exact, so archetypes need neither
speed-ups nor a second similarity; k-means gives centres, which give drift, labels, a stable id
across runs and a colour for every point in the browser's embedding map. The cost is bounded by
the sample and the k x posting-length assignment, both linear in rows.

```python
@dataclass
class Archetype:
    id: str; size: int; label: list[str]; pattern: str; pattern_share: float
    exemplars: list[str]                 # session ids
    sample_entities: list[str]           # <= 5 distinct entities, best exemplar each
    created: str                         # ISO day of the fit that created it

def fit(rows: "CSR", cfg: Config, *, prev: Sequence[Archetype] = (), prev_centres=None
        ) -> tuple[list[Archetype], "np.ndarray"]
def assign_block(centres: "Segment", q: "CSR", min_sim: float) -> tuple["np.ndarray", "np.ndarray"]
def population_report(state: "PatternState", live: "ArchetypeCounts", window: tuple[float, float],
                      cfg: Config) -> dict      # archetypes[], emerging[], vanished[], drift{}
```

### 13.6 Motif mining across entities

Each session's class motifs (top 8) and route motifs (top 4) are mined across the whole run:

* **Shuffle by motif.** The FPRINT pass emits `(motif, start, entity, cluster-key hash, session
  flagged, session_id)` for each of them into `MOTIF_SHARDS` (16, a fixed constant of the
  format, not an execution setting) spill runs by `crc32(motif) % 16`. Each shard is merged in
  `(start, entity)` order and fed to one `SpaceSaving` of `motif_capacity / 16` counters. Every
  motif is counted in exactly one sketch, always in the same order, so the result does not depend
  on `--workers` or `--partitions` (Space-Saving summaries are not associative under
  truncation, so they are never merged).
* **Per counter** (`SpaceSaving.attach`): a `KMV` of entity hashes and one of cluster-key hashes,
  first and last seen, flagged sessions, and the first 5 session ids.
* **Baseline knowledge.** `build_baseline` adds every baseline session's motifs once to a
  `CountMin` (2^20 x 4, uint16) and keeps the motifs found in more than `motif_common_share`
  (1%) of baseline sessions as the **common-motif stop set** (`R+`, `R>F>R`-like shapes that
  every browser makes).

From these the report gives:

* `motifs.shared`: motifs used by >= `motif_shared_entities` (5) distinct cluster keys in the
  live run whose baseline count estimate is <= `motif_rare_max` (2) — the same new sequence from
  many unrelated clients (a kit, a botnet, a new app version). Sorted by `(-cluster keys,
  motif)`, at most 50.
* `motifs.novel`: motifs of flagged sessions whose baseline count is 0 (count-min only
  over-estimates, so "0" is certain), at most 50.
* Per session, its motifs with `novel` and `shared_by` (estimated cluster keys).

Motif novelty is a **pattern** input (the `motif` predicates and the campaign signature), not a
new signal: a novel motif alone is not evidence of an attack.

### 13.7 Campaigns (`campaigns.py`)

A campaign is one operation seen as many sessions: across entities (a /24 rotating, a botnet),
across days (a scanner that returns daily), across categories (AFD, then APIM, then the origin)
and, with extra sources, across the cloud control plane (13.9).

**Candidates.** A session is a campaign candidate when its top attack or abuse pattern has
`score >= campaign_min_score` (0.6), or it is an anomaly with a severity >= 2 signal, or it is a
member of an emerging group whose top pattern is attack or abuse.

**Signature.** Six components, each a short interned string:

| | Component | Value |
|---|---|---|
| P | pattern | top attack/abuse pattern id, else `anom:<strongest signal kind>` |
| M | motif | the session's most frequent class motif that is not in the common-motif stop set, else `-` |
| U | client | the UA family for non-browsers; `browser` for browser families |
| J | TLS | the most frequent JA4, else `-` |
| T | timing | `p<round(log2 period_s)>` when periodic; `m` for machine; `b<int(log2(tempo + 1))>` for burst; else the shape |
| H | target | the top host, or the `net:` target |

**Linking keys** (band keys, so that a campaign survives the rotation of any one component): `P|M|U`,
`P|M|J`, `P|M|T`, `P|U|J|T` and `P|H|U|T`; a key with a `-` component is not formed. When
`P` is `agentic_attack` every key also carries `H` (`P|H|M|U`, `P|H|M|J`, `P|H|M|T`,
`P|H|U|J|T`): agentic frameworks are tools many operators run, so the same framework aimed at
another site is not evidence of the same operation, and linking the two would hand one actor
the other's kill chain (scenarios 15 and 16 share a TLS stack and a motif). Each
candidate's keys go into one union-find: a key maps to the first candidate that had it (one
`dict` entry per key, never a list of pairs), so linking is O(candidates x keys). Pattern
equality is in every key, so a scanner never links with a stuffing run because they share a UA.

**Persistence and growth.** The pattern state (13.10) holds the campaigns of earlier runs and an
index `key → campaign id`. A live group that holds a key of an existing campaign joins it; a
group that touches several existing campaigns merges them into the oldest (smallest id), the
others keep a `merged_into`. A new group becomes a campaign when it spans >= `campaign_min_keys`
(2) cluster keys, or 2 or more days, or has a high-confidence attack match (a single actor's
operation, so a kill chain can attach to it), or has a member whose `agentic_attack` match scores
>= `campaign_min_score` (an adaptive automated attack is one operation however few sources it used). Ids are `K0001, K0002, ...`, given in order of the
group's earliest `(start, entity)`. The `baseline` command links the baseline days the same way,
so a campaign first seen on baseline day 8 is already in the state when its live sessions arrive.

```python
@dataclass
class Campaign:
    id: str
    status: str                       # "active" (seen in this run) | "dormant" | "merged"
    merged_into: str = ""
    patterns: dict[str, int]          # pattern id → sessions (HLL estimates, rounded)
    signature: dict[str, str]         # the components of its first member
    keys: list[str]                   # <= 32 linking keys
    first_seen: float; last_seen: float
    days: list[str]                   # "YYYY-MM-DD", sorted, <= 400
    sessions: int                     # HLL of session ids, estimate
    entities: int; networks: int      # HLL estimates
    sample_entities: list[str]        # first 20 by (start, entity)
    sample_networks: list[str]        # first 20
    hosts: dict[str, int]             # top 10
    categories: dict[str, int]
    ips: list[str]                    # <= campaign_ips attacker IPs (first seen), for the kill chain
    success: dict[str, int]           # sessions with: sensitive_ok, waf_through_ok, login_ok,
                                      #   s5xx_after_attack, large_response, upload_ok, shell_calls,
                                      #   id_enum_ok, mutation_through (HLL estimates)
    max_risk: int
    kill_chain: dict | None           # 13.9
    live_sessions: list[str]          # this run only, <= 50
```

Each campaign keeps its per-day HLLs for the last `campaign_day_detail` (14) days and folds older
days into the campaign-wide HLLs. Campaigns not seen for `campaign_ttl_days` (90) are dropped; above
`campaign_max` (50 000) the oldest `last_seen` go first (ties: id).

**Flagging.** With `flag_campaigns`, a live session is an anomaly of type **CAMPAIGN** when its
campaign has 2 or more days or `campaign_min_keys` networks and an attack pattern, and of type
**PATTERN** when its top match is attack-family with `score >= pattern_flag_score` (0.8) and
confidence high. Both join OUTLIER and CLUSTER in `types`, go through the analyst, count for the
exit code, and respect `suppressed` (known scanners) and the good-bot cap (section 15).

### 13.8 Adaptive automated attacks (ARTEX-like)

**Principle: behaviour gives execution labels; attribution needs host telemetry.** Everything
below is web behaviour (and client-written user agents), which fast scanners and scripts share
with AI-driven frameworks. The pattern is therefore named "Adaptive automated attack (ARTEX-like
behaviour; AI involvement unconfirmed)"; its id `agentic_attack`, the signal ids `agentic_tempo`
and `agent_ua` and the campaign field `agentic` are kept for compatibility. A user agent is a
client claim: an attack indicator, never evidence of who or what generated the traffic.

The user's threat intelligence (Microsoft's reporting on ARTEX and forks such as AntiFox) describes
agentic offensive frameworks that exploit ASP.NET and IIS vulnerabilities at machine speed: they
probe, retry variations, move to the next stage, and go from first request to highly privileged
cloud access in under three hours. Webprint does not encode any vulnerability-specific detail it
cannot verify (none for "NemesIIS"); it detects the **behaviour** the intel lists, and the generic
ASP.NET/IIS exploitation indicators, from the web logs, and joins the post-exploitation behaviour
from optional extra sources (13.9).

| Intel signal | Webprint evidence |
|---|---|
| Hundreds of distinct paths or Graph/API calls in minutes | `agentic_tempo` (`routes_window`, APIM operations included); Graph bursts from `graph` episodes (13.9) |
| Bursts of failed sign-ins or reconnaissance from one source | `failure_burst`, `credential_stuffing`, `path_enumeration`, `sensitive_route_probe` on the session; Entra sign-in failure bursts from `aad_signin` episodes joined by IP |
| Agent-framework and tool user agents (`artex`, `norma/`, curl, wget, headless Chromium, Nmap, Python HTTP clients; client claims) | `agent_ua` for `cfg.agent_uas`; UA classes `scripted`, `headless`, `scanner` (Nmap is in `SCANNER_UA`, the others in `SCRIPTED_UA`) |
| Web server processes spawning shells, downloading tools, running commands at speed | `mde_proc` episodes (Defender XDR DeviceProcessEvents) joined by device |
| Rapid secret reads after privilege changes or app credential additions | `kv` episodes after `aad_audit` events, joined by IP and identity |
| High client-error volume with path exploration | `r4xx >= 0.5` with `distinct_routes >= 50` (support predicates), `path_enumeration` |
| Probe, retry variations, move on | `adaptive_mutation` (13.2) |
| Move to the next stage, fast | `stage_progression`, `time_to_stage`, kill-chain `elapsed_s` |
| ASP.NET / IIS exploitation | `aspnet_probe`: ViewState POSTs answered 500, IIS tilde short-name enumeration (`~1` segments), handler probing (`trace.axd`, `elmah.axd`, `WebResource.axd`, `ScriptResource.axd`, `Telerik.Web.UI.WebResource.axd`), `web.config`/`bin/`/`App_Data` probing, `*.asmx?wsdl`/`*.svc` discovery, encoded traversal; then ASPX/ASHX uploads (`U`) and periodic POSTs to them (`C`, `web_shell_c2`) |

**New signals** (section 10.3 has the table rows):

* `agentic_tempo` (pace, severity 3): `routes_window >= agentic_routes` (100 distinct routes or
  operations within `agentic_window`, 300 s), `think_p50 <= agentic_think_s` (1 s) and static
  share <= `agentic_static_max` (0.05). Tags `subsecond`, `nostatic`, `api` (mostly APIM).
* `adaptive_mutation` (structure, 2; 3 when `mutation_through > 0`): `mutation_routes >=
  mutation_min_routes` (2) and `moved_on >= 1`. Tags `methods` (several methods on one route),
  `encoding` (double-encoded variants), `moved_on`, `through`.
* `stage_progression` (structure, 3): at least three stages present, including `exploit` or
  `post`, with `stage_order_ok`, the first recon to the last first-stage within `stage_window`
  (3 600 s). Tags the stage names and `fast` when recon to exploit took < 600 s.
* `aspnet_probe` (structure, 2; 3 with `viewstate_500` followed by a 2xx on that route, or a
  `sensitive_ok` in the ASP.NET families): >= `aspnet_min_routes` (3) distinct ASP.NET-indicator
  routes, or >= `tilde_min` (5) tilde requests, or any `viewstate_500`. Tags the kinds.
* `agent_ua` (structure, 3): a user agent containing one of `cfg.agent_uas` (default `artex`,
  `norma/`, `antifox`; the last is the fork's name from the intel, its UA string is not known
  [unverified]). Matched case-insensitively on the raw UA once per distinct UA (cached), so a
  framework that puts its name anywhere in the UA is caught. Tool-default agents (curl, wget,
  python-requests/httpx/aiohttp/urllib, Go-http-client, HeadlessChrome, Nmap) are **not**
  `agent_ua`: partners and monitors use them legitimately; they are UA-class evidence for the
  `agentic_attack` pattern and keep their existing `scripted_client`/`scanner_ua` signals.

**The `agentic_attack` pattern** (13.4.4): required `distinct_routes >= 20` and one of
`agentic_tempo`, `adaptive_mutation`, `stage_progression`; support `agent_ua` [3], each of
`agentic_tempo`, `adaptive_mutation` and `stage_progression` again [2] (two or three of the
defining behaviours together are much stronger evidence than one), UA scripted [1], UA headless [1], `subsecond_share >= 0.5` [1], `static_share <= 0.02` [1], `r4xx
>= 0.5` [1] with `distinct_routes >= 50` [1], `aspnet_probe` [2], `failure_burst` or
`credential_stuffing` [1], `waf_rule_family_spread` [1], `path_enumeration` [1],
`sensitive_route_probe` [1], `waf_bypass_success` [2], `stages >= 3` [2], `client_switch` [1],
`periodic_beacon` [1] (the post-exploitation beacon); timing `machine`; motifs as in the table.
The parts an agent's run is made of (`vuln_scanner`, `forced_browsing`, `injection_probing`,
`waf_evasion_tuning`) carry `agentic_tempo` [3] as an against-predicate, so on an agent's
session the whole (`agentic_attack`) outranks its parts; a scanner at human-tool pace keeps its
own pattern.
MITRE on the session: T1595.002, T1595.003, T1190, T1110, T1505.003, T1059; the kill chain adds
T1552.005, T1555.006, T1098.001, T1098.003, T1087.004 and T1526 per stage (13.9).

An agentic campaign (a campaign whose members match `agentic_attack`) is reported with
`agentic: true`, its kill chain, and `machine_speed: true` when its chain from first web request
to the last stage took less than `killchain_window` (3 h).

**ARTEX marks (0.1.7, section 31.6 and 31.7).** Worker (intent) IDs such as `i<digits>`, task
paths `tasks/<n>/i<id>`, loot names and self-naming tokens (`artex_<word>`, `artx_<hex8>`,
`pentest-<word>`) are client- or operator-written text. They are shown as **leads** in
`report.artex`, the Workers view and the KQL export, and never feed a signal, pattern, risk
factor, verdict, attack tier, campaign key, execution label or AI state. In particular a task
path in a Defender command line is not "AI tooling recorded" (D3): that still needs a CISA
host artefact joined at high confidence.

### 13.9 Extra sources and the kill chain (`extras.py`, `campaigns.py`)

*0.1.7 additions (section 31.7):* two marks-only sources, `aks_audit` (kube-audit,
kube-audit-admin, `AKSAudit`, `AKSAuditAdmin`) and `dns` (`DNSQueryLogs`, `AZFWDnsQuery`, the
`AzureFirewallDnsProxy` text), which make no episode and no kill-chain stage. A record that a
cheap reject would drop but that carries a worker ID with more than a bare ID, or a name token,
is kept as kind `"mark"`; it goes to the marks stream only (`extras_kept_mark`), never to
episodes, so campaigns and scores cannot move. Bare IDs from extras go to a bounded per-run ID
map (`extras_kept_mark_id`) that is joined only to IDs already shown from web marks.

The four web categories cannot see process creation, Key Vault reads or directory changes. Those
come from **optional** Event Hub sources, parsed into compact `ExtraEvent`s, reduced to
**episodes** per key, and joined to campaigns. They are never sessionized, fingerprinted or put
in the vector store: they are correlation inputs. Every one is optional; with none of them the
kill chain shows the web stages and says which sources would show the rest.

**Sources** (category aliases in `EXTRA_CATEGORY_ALIASES`, read case-insensitively; shapes not
seen in the user's sample are marked [unverified] and every field is optional):

| Source | Category (record) | Fields read | Kept |
|---|---|---|---|
| `mde_proc` | Defender XDR streaming API: `AdvancedHunting-DeviceProcessEvents` (`properties` holds the table columns) | `Timestamp`, `DeviceName`, `DeviceId`, `ActionType`, `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessParentFileName`, `AccountName`, `SHA256`, `ReportId` | device (lower-case short name), parent, grandparent, child (file names, lower-case), account, SHA256, and **verbs** classified from the command line, which is then dropped (`redact_extra` replaces every column whose name contains `commandline`, in any case, in enveloped and flat records) |
| `kv` | Key Vault diagnostic `AuditEvent` (only when `resourceId` contains `/VAULTS/`) | `time`, `operationName`, `resultSignature`/`httpStatusCode`, `callerIpAddress`, `identity.claim` (`oid`, `appid`, `upn` and their long claim-URI forms), `properties.id`, `correlationId` | vault, operation, ok, caller IP, actor (`oid:`/`app:`/`upn:`), object name (secret/key/certificate name; hashed when `extras_hash_names`), never the version or a value |
| `aad_audit` | Entra `AuditLogs` | `properties.activityDisplayName`, `result`, `initiatedBy.user.userPrincipalName`/`ipAddress`, `initiatedBy.app.appId`/`servicePrincipalId`, `targetResources[].id`/`displayName`/`type`, `correlationId` | operation, ok, actor, actor IP, target ids/names (<= 4); an `Application` target's `id` is its *object* id (`appobj:`), and its client id (`app:`, what Key Vault and Graph name) is taken from the target's `appId` or the record's `additionalDetails` AppId (kept by `redact_extra`); `modifiedProperties` dropped (they can hold key ids) |
| `aad_signin` | `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs` | entraprint's mapping (`ipAddress`, `userPrincipalName`/`servicePrincipalId`, `appId`, `resultType`, `userAgent`) | IP, actor, app, ok, error code, UA family |
| `graph` | `MicrosoftGraphActivityLogs` [unverified casing] | `IPAddress`, `RequestUri`, `RequestMethod`, `ResponseStatusCode`, `UserAgent`, `AppId`, `ServicePrincipalId`, `UserId` | IP, actor, method + route template (`route.template` of the path after the version segment), status; query values dropped |

```python
class ExtraEvent(NamedTuple):
    id: str          # de-duplication key (ReportId / correlationId+operation / id), stable
    source: str      # "mde_proc" | "kv" | "aad_audit" | "aad_signin" | "graph"
    kind: str        # "proc_spawn" | "secret_read" | "secret_list" | "app_credential_added" |
                     # "privilege_change" | "signin_failed" | "signin_ok" | "graph_call"
    ts: float
    ip: str = ""     # caller / initiator IP; "" for process events
    actor: str = ""  # "oid:<guid>", "app:<appid>", "upn:<upn>", "sp:<id>", process account
    device: str = ""
    target: str = "" # child process, object name, target app id, Graph route, sign-in app
    parent: str = ""
    detail: str = "" # verbs csv, operation name, error code
    ok: bool = True

def parse_extra(rec: dict, cat: str, cfg: Config, stats: Counter) -> ExtraEvent | None
def redact_extra(rec: dict, cat: str, cfg: Config) -> dict      # for eventhub.JsonlSink
```

**Cheap rejects** (counted): a process event is kept only when its parent or grandparent is a
web-server process (`cfg.web_server_procs`: `w3wp.exe`, `node`, `node.exe`, `java`, `java.exe`,
`python`, `python.exe`, `python3`, `dotnet`, `dotnet.exe`, `php-cgi.exe`, `httpd`, `tomcat*`)
and the child is not in `BENIGN_CHILDREN` (`csc.exe`, `vbc.exe`, `conhost.exe`, `werfault.exe`,
the ordinary ASP.NET compilation and crash helpers); Key Vault events only for read and list
operations (`KV_READ_OPS`: `SecretGet`, `SecretList`, `SecretListVersions`, `KeyGet`, `KeyList`,
`KeyDecrypt`, `KeyUnwrap`, `CertificateGet`, `CertificateList`, ...); audit events only for
`APP_CRED_OPS` (`Add service principal credentials`, `Update application – Certificates and
secrets management`, `Add owner to application`, `Add owner to service principal`, `Add service
principal`) and `PRIV_OPS` (`Add member to role`, `Add eligible member to role`, `Add app role
assignment to service principal`, `Add delegated permission grant`, `Consent to application`);
Graph and sign-in events always (they are rate-only). **Verbs** from a command line, by one
combined, gated regex: `shell` (child in `SHELL_PROCS`: cmd, powershell, pwsh, bash, sh),
`download` (curl/wget/certutil `-urlcache`/bitsadmin/`Invoke-WebRequest`/`iwr` with a URL),
`recon` (whoami, net, net1, nltest, ipconfig, systeminfo, tasklist, quser, hostname), `encoded`
(`-enc`/`-EncodedCommand`/base64 blobs), `imds` (`169.254.169.254`, `/metadata/identity`),
`persistence` (schtasks, reg add, sc create). The command line itself is never stored.

**Episodes.** Extra events are keyed and run through the same map-shuffle-reduce (a separate run
family keyed `x:<source>|<key>`, partitioned by `crc32`): `mde_proc` by `(device, parent)`, `kv`
by `(vault, actor, ip)`, `aad_signin` by `ip`, `graph` by `(actor, ip)`; audit events are their
own episodes. An `EpisodeAcc` (`__slots__`, first, last, n, a sliding-window maximum over
`proc_window`/`kv_window`/`signin_window`/`agentic_window`, distinct targets up to 64, verbs, ok
counts) closes after `idle_gap`. An episode **qualifies** and goes to the parent when:

| Source | Qualifies when | Kill-chain stage |
|---|---|---|
| `mde_proc` | any `shell`, `download`, `encoded`, `imds` or `persistence` verb, or >= `proc_velocity` (10) children within `proc_window` (300 s), or a child new for that `(device, parent)` in the extras profile | `foothold` |
| `kv` | >= `kv_burst` (20) reads within `kv_window` (300 s), or >= `kv_distinct` (10) distinct objects, or an `(vault, actor)` / caller /24 new in the extras profile with >= 3 reads | `credential_access` |
| `aad_audit` | always (app-credential and privilege operations are rare) | `privilege` |
| `aad_signin` | >= `signin_fail_burst` (20) failures within `signin_window` (300 s) from one IP, or a success after such a burst | `credential_attack` |
| `graph` | >= `graph_burst_ops` (50) distinct route templates within `agentic_window` | `cloud_recon` |

Everything else is counted and dropped in the reduce task; at most `extras_max_events` (100 000)
qualifying episodes reach the parent (earliest first, the rest counted). The **extras profile**
(KV `(vault, actor)` → known /24s up to 16; `(device, parent)` → known children up to 32; Graph
actor → known /24s up to 16) is learned from baseline extras and stored in the pattern state.

**Joins** (in the parent, episodes in time order, so a join made by an earlier episode can carry
a later one):

| Join | From | To | Confidence |
|---|---|---|---|
| IP | episode IP (KV caller, audit initiator, sign-in, Graph) | a campaign's attacker IPs (`Campaign.ips`) | strong |
| /24 | the episode IP's /24 | a campaign's networks | weak |
| Device | Defender `DeviceName` | a host the campaign touched, through `cfg.device_map` (device → site or origin host), or automatically when the device name equals an App Service `ComputerName` or the first DNS label of an origin host the campaign reached | strong (map) / weak (automatic) |
| Identity | KV actor, audit target or initiator, Graph actor | `cfg.site_identities` of a host the campaign touched (managed identity object ids or app ids), **or** an identity added to the campaign by an earlier joined episode (an app that got a new credential, then reads secrets) | strong |

An episode joins a campaign when one of these matches and its time falls within
`[first hostile web request - killchain_lead, first hostile web request + killchain_window]`
(600 s and 3 h by default). Unjoined qualifying episodes are reported separately
(`extras_unlinked`, top 20 by stage order then time): a Key Vault burst with no web campaign is
still worth a look.

**The kill chain** of a campaign (in canonical order: `recon`, `probe`, `credential_attack`,
`exploit`, `foothold`, `privilege`, `credential_access`, `cloud_recon`; the web stages come from
member sessions' `MotifAcc` stages and signals):

```json
{"stages": {"recon": 1765702800.0, "probe": 1765703160.0, "credential_attack": 1765703640.0,
            "exploit": 1765704000.0, "foothold": 1765704300.0, "credential_access": 1765705200.0,
            "privilege": 1765706700.0, "cloud_recon": 1765707300.0},
 "time_to_stage": {"probe": 360, "exploit": 1200, "foothold": 1500, "...": 0},
 "elapsed_s": 9000, "within_window": true, "full_chain": true, "machine_speed": true,
 "order_ok": true,
 "events": [{"ts": 1765704300.0, "stage": "foothold", "source": "mde_proc", "join": "device",
             "confidence": "strong", "what": "w3wp.exe → cmd.exe (shell, recon) x25 in 3 min on web-iis01"}],
 "missing_stages": [], "missing_sources": [],
 "mitre": ["T1190", "T1505.003", "T1059", "T1552.005", "T1555.006", "T1098.001"]}
```

(Classification, 13.14: the chain also carries `stage_basis`, `full_chain_observed` (full with a
host foothold joined from Defender), `full_chain_inferred` (full, but the web-to-host step rests on
a status-inferred web success) and `confirmed_by`. `full_chain` keeps its value, equals observed
or inferred, and is deprecated as a single flag; the UI and cli say "FULL CHAIN (observed)" or
"FULL CHAIN (web-inferred)".)

`full_chain` is true when, within `killchain_window` from the first to the last first-of-stage
time, there are >= `killchain_min_stages` (4) distinct stages including a web `probe` or
`exploit`, a `foothold` or a web `exploit` with success, and a `privilege` or
`credential_access`. `order_ok` checks the partial order the intel describes: `recon` <= `probe`
<= `exploit` <= `foothold` <= each of `privilege`, `credential_access`, `cloud_recon` (those three
in any order among themselves, since an attacker may read secrets with a stolen managed-identity
token before or after adding an app credential), and `credential_attack` after `recon`, each
comparison allowing `killchain_slack` (600 s) of overlap. Web sessions with `failure_burst` or
`credential_stuffing` also give the `credential_attack` stage. `events` holds at most
50 entries (the first of each stage, then by time). `missing_sources` names the extra sources
that had **no records at all** in the run (so the operator knows the chain could not be seen,
rather than that it did not happen); `missing_stages` the stages without evidence. The report's
top-level `sources` gives record counts per category, web and extra.

### 13.10 Pattern state

The pattern layers keep a small state beside the profiles and vectors (section 12.2):

```
state/vNNNN/patterns/
  library.json          the active library (canonical JSON) and LIBRARY_VERSION
  prototypes.npy        P x dim float32 (learned or declared, 13.4.3); prototypes.json (ids, learned?)
  centroids.npy         k x dim float32;  archetypes.json.gz (13.5 Archetype records)
  arch_days.json.gz     day list; arch_hll.npy (archetypes + 1) x days x 4096 uint8 (sessions),
                        arch_keys_hll.npy (cluster keys), days beyond 60 folded away
  motif_cms.npy         2^20 x 4 uint16;  motif_common.json.gz (stop set)
  campaigns.jsonl.gz    one Campaign per line (id order); campaign_hll.npy (per campaign-day
                        sessions/entities/networks/success HLLs, p = 8); campaign_keys.json.gz
  extras_profile.json.gz
```

`detect` **updates the pattern state** (campaigns, archetype day populations) and saves a new
state version in which only `patterns/` changed (every other file is a hard link, section 12.2),
unless `--pattern-readonly` is given. Profiles and vectors still change only with `--learn`.
Updates are **idempotent**: every count that a run adds is a HyperLogLog union of session ids,
cluster keys or entities, so running `detect` twice on the same file, or on overlapping files,
gives the same state and the same report the second time (tested). `watch` updates it every
`--every` poll. `baseline` (build) creates it; `baseline --append` extends it like a detect with
`--learn`.

```python
@dataclass
class PatternState:
    library_version: str
    prototypes: "np.ndarray | None"; proto_ids: list[str]; proto_learned: list[bool]
    archetypes: list[Archetype]; centres: "np.ndarray | None"
    days: list[str]; arch_hll: "np.ndarray"; arch_keys_hll: "np.ndarray"
    motif_cms: CountMin; motif_common: frozenset[str]
    campaigns: dict[str, Campaign]; campaign_keys: dict[str, str]
    extras_profile: dict
    def save(self, d: Path) -> None ; @classmethod
    def load(cls, d: Path) -> "PatternState"     # a state without patterns/ loads with empty layers
```

### 13.11 Determinism and cost

* **Same answer at any scale** (section 2.3.7) holds for every pattern output: pattern matching
  and step symbols are pure per session; motifs are counted in fixed shards in fixed order;
  archetype samples are chosen and ordered by a hash of the session id; k-means runs in one
  process with a seeded `random.Random`; learned prototypes and archetype label counts are
  integer or fixed-point sums; exemplars and samples are exact top-k under total orders;
  HyperLogLog, KMV and count-min merges are order-free; campaign linking runs in the parent over
  candidates sorted by `(start, entity)`; kill-chain joins run over episodes sorted by `(ts, id)`.
* **No N x N**: archetype fitting scores sample rows against k centres; assignment and prototype
  scores are B x k and B x P blocks; emerging groups and campaign links use thresholded sparse
  range search over bounded candidate sets and union-find over keys.
* **Hot path costs** (targets in section 2.9): `MotifAcc.add` adds about 10% to REDUCE (integer
  work and one `bisect`); pattern matching, gated, runs at >= 50 000 sessions/s per core;
  assignment at >= 100 000 rows/s per core; campaign linking of 1 000 000 candidates in < 20 s.
* **Bounds** are listed in section 2.6.

### 13.12 What the browser's Patterns view needs

The browser app (section 22) gets a **Patterns** view. Everything it needs is in the report
(section 14) and, for parity, in two exports:

* the library as JSON (`webprint patterns list --json`, shipped in the app) so the JS engine
  evaluates the very same predicates on the same `PatternView` features (which `results` rows
  carry as `pattern_view` with `--detail`);
* the centroids and prototypes (`webprint patterns export --state DIR --out DIR`: `.npy` files
  plus `archetypes.json`), so the JS engine assigns archetypes and scores prototypes on its own
  vectors and the parity tests can compare them with Python's.

Views: per-anomaly library matches with their `because`/`against`/`missing` lines; an archetype
map (the UMAP/PCA projection of `results` vectors, each point coloured by `archetype`, centres
projected with the same transform, emerging groups highlighted); the emerging/vanished/drift
list with daily population sparklines (`archetypes[].days`); shared and novel motifs; and a
campaign timeline (days on the x axis, one lane per campaign, dots per session sized by
requests and coloured by network, kill-chain events from extra sources on the same time axis).

### 13.13 Implementation notes (where the code differs from the text above)

These are deliberate and tested (`tests/test_patterns.py`); the text above is the design, this
list is what ships.

* **Module layout.** The engine-side glue of the pattern layers (what FPRINT, EMBED and the parent
  do at `baseline` and `detect`, section 13.1) lives in `patternrun.py` (`PatternCtx`,
  `PatternRun`); `engine.py` calls it. `engine.refit_archetypes(state)` backs `patterns refit`.
* **`SessionAgg.origins`** (section 8.2 gains a field): the origin hosts / App Service
  `ComputerName`s a session reached (at most 8, filled by `MotifAcc`). The automatic and mapped
  device joins of 13.9 need them; `Campaign.origins` (<= 16) carries them.
* **Step symbol `N`** covers every other 4xx (404, 400, 405, ...; not 401/403/429, which keep
  `D` and `Q`), not only 404.
* **Gap histogram edges** (`motifs.GAP_EDGES`): 0.125, 0.25, 0.5, 1, 2, 4, 8, 15, 30, 60, 120,
  300, 600, 1800, 7200 s (16 buckets, the last open), i.e. log2 below 8 s and human time units
  above, rather than log2 throughout.
* **Prototype similarity** is `min(1, cosine / PROTO_FULL)` with `PROTO_FULL = 0.5`. A session
  vector carries hundreds of route, status and host tokens besides the handful a prototype names,
  so even a perfect member's cosine rarely exceeds ~0.5; unscaled, no declared prototype could
  ever lift a match to `high`. With no prototype scores (`proto_scores=None`) the score is the
  rule alone.
* **Learned prototypes** use the session's top `pattern_top_k` matches with `rule >= 0.8` (not
  every applicable pattern).
* **Graph episodes** count distinct concrete *resources* (a digest of the concrete path, kept in
  `ExtraEvent.parent`) within `agentic_window`, not distinct route templates: 300 reads of
  `/users/{id}/memberOf` are 300 resources but one template. `graph_burst_ops` applies to that
  count. The `mde_proc` episode key's `parent` is the web-server ancestor of the process.
* **Several identities** of one actor are kept comma-separated in `ExtraEvent.actor`
  (`oid:...,app:...,sp:...`); every one of them can make an identity join.
* **Kill-chain events** carry `joins` (every join kind that matched: `ip`, `device`, `identity`,
  `/24`) beside `join` (the strongest: ip, device, identity, /24 in that order).
* **Campaign state.** Campaign-wide HyperLogLogs (sessions, entities, networks, per pattern,
  success kind, host and category) plus the sorted `days` list; per-day campaign HLLs are not
  kept. `refresh()` recomputes the estimates.
* **A campaign is also founded by an adaptive automated attack**: a group with a member whose
  `agentic_attack` match scores >= `campaign_min_score` qualifies on its own (see 13.7), and a
  campaign is `agentic` when any member has such a match (not only when it is the top attack
  match).
* **`net:` sessions** repeat the traffic of their `ip:` sessions, so they are campaign candidates
  only for net-level evidence (a pattern whose kinds are only `net`, or a `distributed_*`
  signal of severity >= 2). Otherwise a /24 aggregate of one actor links that actor into an
  unrelated campaign.
* **Kill chains** are computed for campaigns with joined episodes or with an agentic member
  (web stages alone: `artex_web_only` reports `recon`, `probe`, ... and `full_chain: false`).
* **Anomaly `campaign`** summaries also carry the campaign's `success` and `kill_chain` (the
  analyst reads them); `emerging` (the emerging-group id) appears on members of an emerging group.
* **Emerging labels** are the most frequent bounded-vocabulary tokens of the group's members
  (ties: token), not a c-TF-IDF against the baseline archetypes (the baseline label counts are
  not kept in the state). Rare archetypes with status `emerging` are listed as `kind: "rare"`.
* **Store metadata columns** for the top pattern and the archetype are not added; per-pattern
  counts come from the live sessions' compact pattern tuples, archetype populations from the
  pattern state.
* **`extend_baseline`** (`detect --learn`, `baseline --append`) does not assign archetypes or
  learn prototypes; `patterns refit` does (labels from stored metadata: signal and kind tokens).
* **The extras profile** is learned at `baseline` from the baseline's episodes (qualifying ones
  and novelty candidates, which are exactly the `mde_proc` and `kv` episodes the profile needs);
  `detect` does not update it.
* **`LivePipeline`** buffers extra-source events per poll (at most `extras_max_events`) and
  reduces them to episodes at the poll; an episode spanning two polls is two episodes.
* **Catalogue ids** of the library point at `catalogue.RULES` as numbered there (for example
  credential stuffing `WEB-021`, distributed spray `COR-002`, key guessing `APIM-002`).

### 13.14 Classification (two axes)

Every session gets two separate assessments, and neither changes the other:

* **Attack confidence**: is the activity malicious? Tier `high | medium | low | none`, with a
  **basis** (`analyst`: the triage verdict of an anomaly; `signals`: the attack signals and the
  attack/abuse patterns of any other session) and an **outcome** (`attempted | indicated |
  confirmed`, or none).
* **Execution**: how was it run? A primary label `interactive | scripted | adaptive |
  ai_suspected | ai_confirmed | mixed | unknown`, with per-label confidence and evidence.

In this release the execution axis is descriptive only: it never changes `risk_score`, a
verdict, ranking, campaign membership or campaign ids. Existing report fields keep their values;
everything below is additive. The rules follow from what web logs can and cannot show:

* web logs can show automation; they rarely prove AI involvement. `ai_confirmed` needs host
  telemetry (a Defender `mde_proc` tool artefact joined to the campaign at high confidence: a hash
  or command line); `ai_suspected` needs adaptive automation at medium or above **plus** a
  corroborator that is not a claim (an attributed CISA address that is neither shared nor
  claimed, campaign tooling, an analyst label), and is capped at medium. The reaction-to-failures
  family raises a corroborated low to medium; it is never a corroborator itself (section 30).
  *Superseded 2026-12-31 (user decision, section 30.5):* in the default `ai_reaction_mode`
  "raise", the fired family on an adaptive session (medium or above, not vetoed as interactive
  or mixed) also gives `ai_suspected` at **low** without a corroborator, marked "behaviour only".
  Behaviour alone supports only low; medium still needs an external corroborator, and
  `ai_reaction_mode` "strict" restores the rule above (no label without a corroborator). The
  campaign roll-up keeps this: a behaviour-only member (`react.effect = "behaviour_only"`, read
  from the member's packed reaction word) counts toward low only, so the campaign label is medium
  only with two members that each have an external corroborator (review F1);
* user agents, referers, AI-like wording and prompt-injection text are written by the client.
  They are listed under `claims[]` with the note "client-written; not attribution evidence" and
  never set an execution tier (they can move `scripted`/`interactive` by at most one weight-1
  step);
* a WAF match, 403, 500 or 2xx is an indication, not proof of exploitation: the outcome
  `indicated` always carries "inferred from status codes" in `missing[]`; `confirmed` needs a
  kill chain confirmed by a backend source joined at strong confidence;
* `interactive` and `ai_suspected` are capped at medium; telemetry completeness caps every
  execution label (`tc < 0.4`: low, `tc < 0.7`: medium); one-second timestamps cap timing and
  concurrency evidence;
* unknown is shown, never hidden: a session below `exec_min_req` active requests, with mostly
  status-less responses, an older aggregate, too little telemetry, conflicting labels or no label
  at low confidence is `unknown` with the reason, and the Overview reports the unknown share among
  attack medium or high.

**Metrics** (`xmetrics.py` / `engine/xmetrics.js`, per session, constant work per request):
peak requests per 60 s and 900 s windows (`r60_max`, `r900_max`, saturating at
`rate_deque_cap`), bursts, gap mean and CV (`gap_cv`, at least `cv_min_gaps` gaps), pauses, idle
and active time, requests in flight (`conc_max`, `conc_share`, needs latency), new routes per
minute (`disc_rate`), parameters, the 9 x 6 reaction matrix (trigger class x next step:
`rca_dep_max`, `rca_classes`, `rca_branching`), recovery after a failure (`recover_classes`), the
first rate limit / challenge / block and what followed (`post_limit`), known-route share and
targeting against the baseline's route popularity, and (`xm.react`, `XM_VERSION` 2) the reaction
to failures: pause, rephrase and follow (section 30). Route families come from `route.route_family`.
Payload contents, state handling, JavaScript execution, link following, application
authorisation, MFA outcome and field names are **not measurable** from these logs (bodies, query
values and cookies are redacted at parse time); they are listed in `report.classify.telemetry`.

**Rules as data.** `classify_rules.py` (36 items in 12 evidence groups, thresholds, caps,
caveats, statement templates, the packed layout) is exported to
`engine/generated/classify_rules.json`; `classify.py` and `engine/classify.js` read it and use
comparisons and integer sums only. A label takes the maximum weight per group (3/2/1), contra
items subtract, and null inputs go to `missing[]` with a reason (`few_gaps`, `no_latency`,
`no_referer`, ...). `adaptive` needs `scripted` at medium or above on observed (non-claim)
evidence. The statement follows the templates; the attack-high + adaptive cell uses
"High-confidence automated attack with adaptive behaviour; AI involvement unconfirmed."

**Report schema (additive).**

| where | what |
|---|---|
| `anomalies[].classification` | `{version: 1, attack {tier, basis, outcome, because, missing}, execution {primary, labels[], unknown_reason, claims[], ai}, metrics, completeness {tc, res, missing}, statement}`; evidence capped at 12 per label |
| `anomalies[].outcome` | `{level, because[], missing[]}` (attack outcome) |
| `anomalies[].risk_factors[].axis` | `attack` or `execution` (heuristic factors only; no score change) |
| `results[].cls` | compact cell `{p, l, a, ab, o, ai, u, tc}` for every session (about 90 B) |
| `report.classify` | `version`, `config` (thresholds, `thresholds_basis: "floors"`), `labels`, `counts` (primaries, attack by basis, the 4 x 7 `matrix` over all sessions, outcome, AI), `unknown` (all, assessable, attack >= medium, by reason), `telemetry` (field shares from the `f_*` parse counters, `tc_bands`, `not_measurable`, `recommend`), `series` (60 s for the last 24 h, 900 s up to 14 days, 86400 s; rows `[idx, 4 x 7 cells, requests]`), `caveats` |
| `campaigns[].classification` | execution mix, attack tiers and outcome, coordination (networks, entities, repeated sequences across networks, overlap, rotation after a limit within `rotate_s`), labels, `ai`, claims, `unknown_share`, statement; `campaigns[].tooling[]` (at most 8 host artefacts) |
| `campaigns[].kill_chain` | `stage_basis {stage: attempt / inferred / corroborated}`, `full_chain_observed`, `full_chain_inferred`, `confirmed_by`; `full_chain` keeps its value (= observed or inferred; deprecated as a single flag) |
| `ips.rows[].classify` (IPS v3) | execution mix, attack tier max, accounts targeted (API keys and users seen on the address's requests; the UI says "keys/users seen", never "0 accounts targeted"), 24 h peak, resumed sessions (`resume_gap`), schedule period, post-limit mode |
| `ips.rows[].attacks[]` | `succeeded_basis: "status_2xx"`, `corroborated` |

Version markers: `SessionAgg.SCHEMA_VERSION` 2, `IPS_VERSION` 3, `CLASSIFY_VERSION` 1;
`STATE_FORMAT` and the IR schema are unchanged. `_Live.cls` holds a packed 32-bit form; the exact
per-label detail is only in `results[]` and the anomaly.

**Analyst and LLM.** `analyse_all` sets the final attack tier from the verdict and moves the
counts, series cells and rollup tiers of sessions whose verdict changed. The "Adaptive automated
attack" action triggers on an execution primary of adaptive or an AI tier (or a machine-speed
kill chain), never on a user agent alone, and says "AI involvement {state}". The prompt carries
the classification (statement, both axes, claims, completeness; no metrics); a Claude summary that
attributes AI beyond the classification gets `llm_note`, and `RESPONSE_SCHEMA` is unchanged.

**UI** (splunk/DESIGN.md 13): the Overview's Classification card (the matrix, whose cells filter
Anomalies to exactly that cell; the unknown share among attack >= medium; AI tooling recorded from
host telemetry; telemetry completeness bands and the least complete inputs; the series chart; the
caveats) and the field completeness and "not measurable" list under Source coverage; Attack,
Execution and AI columns with tier, execution and "unknown only" filters on Anomalies; the session
panel's Classification section (statement, Attack and Execution boxes, label cards, metric tags,
client claims); Execution, Accounts, 24 h peak and Resumed on Threat IPs; Execution and AI on
Campaigns with the coordination block, tooling and the stage basis drawn solid / hatched / dashed;
Attack and Execution columns and a classification summary (mix, highest tier, the statement of the
highest-risk session) on Investigate; per edge host on Assets (sessions by attack x execution, %
unknown, mean completeness, AI tooling recorded only from host evidence); the thresholds and
their basis on Settings. A report without `classify` renders as before with "Classification not
in this report (engine < 0.2)".

**Configuration** (config.py, echoed in `report.classify.config`): `exec_min_req` 10,
`cv_min_gaps` 10, `pause_s` 30, `idle_s` 300, `burst_gap` 1.0, `burst_min` 5, `rate_deque_cap`
4096, `conc_cap` 64, `cv_machine` 0.3, `cv_human` 1.0, `thr_r60` 120, `thr_conc` 4, `thr_disc`
20, `rca_min` 5, `rca_dep_min` 0.3, `recover_k` 5, `rotate_s` 300, `resume_gap` 86400,
`pop_min_entities` 3. They are fixed floors in this release (`thresholds_basis: "floors"`).

**Parity and tests.** The Python and JS twins are byte-identical (splunk/PARITY.md):
`generated/xmetric_vectors.json` (232 streams) and `generated/classify_vectors.json` (kill-chain,
outcome, rule, tier, LLM clamp, campaign, address, series and tooling cases), both written by
`webprint.jsexport` and checked for staleness. `tests/test_xmetrics.py`, `test_outcome.py`,
`test_classify.py` and `test_rollup.py` hold behaviour scenarios and seeded property loops (claims
never raise an execution tier or AI state; removing host evidence never confirms; slowing a stream
never raises scripted; axes never change a score). The browser spec `classify.spec.cjs` checks
both axes on every view in light, dark and forced colours at 1280, 1440, 1920 and 125% zoom, and
the docker e2e compares the page's classification with the report.

**Not in this release** (next minor): baseline-tuned thresholds (`tune --classify`), switching
the execution factors out of the score (`classify_decouple`, with a published verdict and
campaign delta), and an analyst feedback store. The design does not report an "AI attack
percentage".

---

## 14. The report

`detect` returns, and `analyse_all` completes, this JSON (`--report FILE`):

```json
{
  "webprint": "0.1.0",
  "sessions": 812, "requests": 104233,
  "window": {"start": "2026-12-14T00:00:03Z", "end": "2026-12-14T23:59:58Z"},
  "parse_stats": {"records": 110021, "duplicates": 960, "...": 0},
  "enrichment": "off",
  "thresholds": {"outlier": 0.84, "cluster": 0.97},
  "score_distribution": {"p1": 0.41, "p50": 0.99},
  "clusters": [{"id": "C1", "size": 40, "entities": ["ip:..."], "cluster_keys": 4,
                "centre": "<session_id>", "min_similarity": 0.972, "max_similarity": 1.0}],
  "anomalies": [{
    "session_id": "ip:198.51.100.23@20261214T021500Z",
    "entity": "ip:198.51.100.23", "display": "198.51.100.23", "kind": "ip",
    "start": 1765678500.0, "end": 1765679100.0, "requests": 400,
    "types": ["OUTLIER"],
    "nn_score": 0.31, "nn_session": "...", "own_history_score": null,
    "cluster": null, "cluster_score": null,
    "suppressed": null,
    "related": [],
    "signals": [{"pillar": "structure", "kind": "path_enumeration", "severity": 3,
                 "text": "...", "tags": [], "catalogue": ["WEB-018"]}],
    "fingerprint": "Key Signals: ...",
    "features": {"requests": 400, "...": 0},
    "edges": [{"host": "...", "method": "GET", "route": "/.git/config", "...": 0}],
    "matched_patterns": [{"id": "vuln_scanner", "name": "Vulnerability scanner", "family": "attack",
                          "score": 0.91, "rule": 0.93, "proto": 0.85, "confidence": "high",
                          "coverage": 1.0, "margin": 0.42,
                          "because": ["scanner user agent nuclei", "404 on 85% of 400 requests"],
                          "against": [], "missing": ["no WAF match"],
                          "mitre": ["T1595.002 Active Scanning: Vulnerability Scanning"],
                          "catalogue": ["WEB-026", "WEB-018"]}],
    "archetype": {"id": "A31", "sim": 0.74, "label": ["sig:path_enumeration", "ua:nuclei"],
                  "status": "emerging"},
    "motifs": [{"motif": "N+>S>N+", "kind": "class", "count": 41, "novel": false, "shared_by": 3}],
    "timing": {"shape": "machine", "think_p50": 0.4, "period_s": 0.0, "jitter_s": 0.0},
    "stages": {"recon": 0, "probe": 95, "exploit": 540},
    "campaign": {"id": "K0007", "days": 3, "entities": 3, "networks": 3, "new": false,
                 "full_chain": false},
    "analysis": {"backend": "heuristic", "summary": "...", "verdict": "likely_malicious",
                 "risk_factors": [{"score_modifier": 3, "explanation": "..."}], "risk_score": 10,
                 "attack_techniques": ["T1595.003 Active Scanning: Wordlist Scanning"],
                 "catalogue": ["WEB-018", "WEB-019"], "recommended_actions": ["..."]}
  }],
  "sources": {"afd": 61000, "waf": 4100, "apim": 26000, "app": 18900,
              "mde_proc": 0, "kv": 0, "aad_audit": 0, "aad_signin": 0, "graph": 0},
  "patterns": {"library_version": "3f9a0c1d2e4b", "layers": ["library", "motifs", "archetypes",
               "campaigns", "extras"],
               "counts": {"vuln_scanner": {"sessions": 4, "entities": 4, "anomalies": 3},
                          "browser_user": {"sessions": 610, "entities": 598, "anomalies": 0}},
               "unmatched": 41},
  "archetypes": [{"id": "A07", "label": ["timing:periodic", "ua:acmesync", "op:orders/list-orders"],
                  "pattern": "partner_cron", "pattern_share": 0.98, "sample_entities": ["..."],
                  "live_sessions": 3, "live_keys": 1, "base_daily_mean": 3.0, "share_live": 0.004,
                  "share_base": 0.004, "z": 0.0, "status": "stable",
                  "days": [["2026-12-04", 3], ["...", 0]]}],
  "emerging": [{"id": "E20261214-1", "kind": "new", "label": ["ua:shopassist-agent", "..."],
                "sessions": 30, "entities": 30, "cluster_keys": 30, "top_pattern": "scraping",
                "top_pattern_score": 0.55, "max_severity": 1, "sessions_sample": ["..."]}],
  "vanished": [{"id": "A12", "label": ["..."], "expected": 3.1, "observed": 0,
                "sample_entities": ["key:contoso-apim/partner-umbrella"]}],
  "drift": {"jsd": 0.021, "top": [{"id": "A03", "z": 6.2, "observed": 412, "expected": 260}]},
  "motifs": {"shared": [{"motif": "R>l+>L", "kind": "class", "sessions": 52, "entities": 40,
                         "cluster_keys": 6, "baseline": 0, "first_seen": 1765703400.0,
                         "error": 0, "examples": ["..."]}],
             "novel": []},
  "campaigns": [{"id": "K0003", "status": "active", "new": false, "agentic": false,
                 "patterns": {"credential_stuffing": 42}, "signature": {"P": "credential_stuffing",
                 "M": "R>l+>L", "U": "python-requests", "J": "t13d1516h2_...", "T": "p4", "H": "www..."},
                 "first_seen": 1765440000.0, "last_seen": 1765704300.0,
                 "days": ["2026-12-11", "2026-12-14"], "sessions": 52, "entities": 46,
                 "networks": 6, "sample_entities": ["..."], "sample_networks": ["..."],
                 "hosts": {"www.contoso-shop.test": 52}, "categories": {"afd": 52},
                 "success": {"login_ok": 3}, "max_risk": 10, "kill_chain": null,
                 "live_sessions": ["..."], "anomalies": ["..."]}],
  "extras_unlinked": [],
  "learned": 0,
  "results": []
}
```

* **IP allow-list keys** (section 29.6, additive, only when a non-empty list was applied):
  `allowlist`, `ips.rows[].allowlist`, `anomalies[].allowlist`, `campaigns[].allowlist` and
  `ips.totals.allowlisted`. Without a list the report has none of them and its bytes are
  unchanged.
* Times are epoch seconds in anomalies (as entraprint) and ISO strings in `window`.
* `cluster` on an anomaly: `{"id", "size", "entities" (<= 20, sorted), "cluster_keys",
  "min_similarity", "max_similarity"}`.
* `results` only with `detail=True`: every session with `session_id, entity, display, kind,
  start, end, types, nn_score, nn_session, own_history_score, cluster (id), signals, fingerprint,
  edges (<= 25), neighbours {"any", "same_entity", "other_entities"} (each a list of
  {score, session_id, entity, start}), vector ([[col, value], ...]), matched_patterns (top 1 for
  non-anomalies), archetype {id, sim}, campaign (id or null), motifs, timing, pattern_view
  ({feature: value} for the JS parity tests, plus `_obs` and `_ua`, the observability and
  UA-class bits, so `patterns explain` can rebuild the view from the row alone)`. This is the Phase-2 UI feed.
  Above 10 000 sessions it goes to the `detail_out` JSONL file instead (section 12.4) and the
  report holds `"results_file": "<name>"`.
* `anomalies_truncated`, `clusters_truncated` (eligible sessions beyond
  `cluster_max_candidates`), `waf_index_truncated`, `emerging_truncated`,
  `campaigns_truncated` and `extras_truncated` appear only when non-zero.
* Pattern blocks (section 13): `patterns`, `archetypes` (every archetype with a status; the
  `days` series covers the baseline days and the live day), `emerging`, `vanished`, `drift`,
  `motifs`, `campaigns` (active campaigns, plus dormant ones that gained a kill-chain event in
  this run), `extras_unlinked`, `sources`. A layer turned off by `cfg.patterns` leaves its block
  out. Per anomaly: `matched_patterns`, `archetype`, `motifs`, `timing`, `stages` (offsets in
  seconds from the session start), `campaign` (a summary; the full record is in `campaigns`).
  Anomaly `types` may hold `PATTERN` and `CAMPAIGN` beside `OUTLIER` and `CLUSTER`.
* The report holds no timing, worker count, host name or spill path, so it is byte-identical for
  any `--workers` (section 2.3.7). Throughput is printed by `--progress` and `bench`.
* `sampling` only for an opt-in sampled live run (`ir run --live-window "a1,b1;a2,b2"
  --live-budget-rows N`, or the Splunk app's "Analyse a sample"): `{"live": {"blocks":
  [[start, end], ...], "budget_rows": N}}`, the blocks the live window was read from. A run
  over the whole window never has it.
* `learned` only with `learn=True`. `analyst_error` at top level and `analysis_error` per anomaly
  appear only when the Claude analyst failed and the heuristic was used.
* Anomalies are sorted by `(-risk_score, start, entity)` after analysis.
* `ips` (section 25; the full contract is in `splunk/DESIGN.md` section 23) has per-IP metrics
  for the resolved client addresses: the rows (every anomalous IP plus the top 500 by requests),
  the window totals, the per-bucket series, the compare block and `other`. `detect` writes it,
  and `analyse_all` fills the verdict-dependent fields (`ipstats.finish`). Rows list the Azure
  resources each address reached and `totals.resources` the per-resource, subscription and
  resource-group tables (section 25.5).
* Reaction to failures and High fidelity (section 30): `anomalies[].classification.execution.react`
  (the three sub-signals, family, `effect`, note), `report.classify.counts.react`, the `react_*`,
  `ai_reaction_mode` and `hifi_*` constants in `report.classify.config`, the `payload_shape` and
  `preredacted` field shares in `report.classify.telemetry`, `parse_stats.f_pshape` and
  `f_q_preredacted`, `ips.rows[].classify.react` (IPS v5), and `report.hifi` only with
  `detect --hifi`. No shape hash, sample or route hash reaches the report.

---

## 15. Analyst (`analyst.py`)

entraprint's skeleton, rewritten for the web.

```python
SYSTEM_PROMPT: str        # senior SOC analyst for Azure Front Door / WAF / APIM / App Service;
                          # evidence is request metadata only (no bodies, cookies, query values);
                          # say what that leaves unknown; risk_score must equal the sum of the
                          # risk_factors score_modifiers, clamped to 0-10
CONTEXT: dict[str, str]   # "OUTLIER": determine WHY this client session is so unique (scanners,
                          #   injection that got through, web shells, leaked keys, BOLA, origin
                          #   bypass); "CLUSTER": coordinated campaign (stuffing, botnet flood,
                          #   distributed scan) vs sanctioned activity (a marketing campaign, an
                          #   app release, a load test, a CDN prefetch); "PATTERN": confirm or
                          #   reject the library match from the evidence, say what it leaves
                          #   unproven; "CAMPAIGN": one operation over days / networks / log
                          #   sources: judge the whole campaign and its kill chain, including
                          #   fast, adaptive automated (machine-speed) operations
RESPONSE_SCHEMA: dict     # entraprint's: summary, verdict (benign|suspicious|likely_malicious),
                          #   risk_factors[{score_modifier:int, explanation}], risk_score:int,
                          #   attack_techniques[], recommended_actions[]; additionalProperties false

def build_prompt(anomaly: dict, anomaly_type: str) -> str
    """Evidence keys: session_id, entity, display, kind, types, nn_score, own_history_score,
    cluster, related, suppressed, signals, fingerprint, features, edges, matched_patterns,
    archetype, motifs, timing, stages, and for a campaign its summary (days, entities, networks,
    patterns, success, kill chain stages and events). Nothing else."""
def heuristic_analysis(anomaly: dict, anomaly_type: str, campaign_min_keys: int = 2) -> dict
def heuristic_risk(anomaly: dict, anomaly_type: str | None = None, campaign_min_keys: int = 2) -> int
    """The score only, no text (about 10x cheaper): the engine's ranking pass of 12.4 step 9."""
def primary_type(anomaly: dict) -> str     # CAMPAIGN > CLUSTER > OUTLIER > PATTERN; the prompt
                                           #   names the other types the anomaly carries
class ClaudeAnalyst:
    def __init__(self, model: str = "claude-opus-5-5", effort: str = "medium", client=None) -> None
    def analyse(self, anomaly: dict, anomaly_type: str) -> dict
def analyse_all(report: dict, backend: str = "heuristic", model: str | None = None, *,
                effort: str | None = None, concurrency: int = 4, campaign_min_keys: int = 2,
                analyst: ClaudeAnalyst | None = None) -> dict
    """Completes each anomaly's campaign summary from report["campaigns"] (patterns, success,
    signature, hosts, kill chain, days) for the analysis without changing the report's summary.
    Claude requests run `concurrency` at a time, placed by position. Model: `model`, else
    $WEBPRINT_CLAUDE_MODEL, else claude-opus-5-5; effort: `effort`, else $WEBPRINT_CLAUDE_EFFORT,
    else medium. A credentials error on the first request disables Claude for the run."""
```

**Heuristic scoring.** One factor per signal except `new_client`, with `score_modifier =
severity`. Cluster: +2 ("near-identical behaviour from N networks"). `nn_score < 0.5`: +1.
`risk_score = clamp(sum, 0, 10)`. Caps, each added as a negative factor so the sum still equals
the score:

* *Churn cap 6:* a non-cluster session whose signals are all in
  `{new_client, novel_route, novel_host, novel_method, novel_ua_family, novel_ja4, rare_ua,
  rare_ja4, unusual_hour, tls_downgrade, scripted_client}` (a new partner, an app release).
* *Good-bot cap 3:* the session's only bot class is `good` and it has no `waf_attack`,
  `sensitive_route_probe` or `path_enumeration`.
* *Suppressed cap 2:* `suppressed` is set.
* *Benign-pattern cap 4:* the top match is benign-family with confidence high and the session
  has no severity-3 signal (a partner cron with a new IP, a crawler on a new page).

Each cap is applied to the raw (unclamped) sum, so the factors always add up to the capped
score (entraprint compared the cap with the clamped score, which left the sum above it). When
several caps apply, the lowest wins. "Only bot class `good`" reads `features["bots"]` when the
fingerprint provides it, else `machine_speed_crawl` at severity 1 (given only for verified good bots). A top match
`search_crawler` alone is not enough (it can rest on the user agent), and the cap never applies
when the session also has `id_enumeration`, `large_response`, `credential_stuffing`,
`payload_pattern` or `failure_burst`.

Pattern and campaign factors (section 13): an attack-family top match with confidence high +1
(medium +0); a campaign of 2 or more days, or of `campaign_min_keys` or more networks, +1; a
campaign success indicator (`sensitive_ok`, `waf_through_ok`, `login_ok`, `upload_ok`,
`shell_calls`) +1; a kill chain with a non-web stage joined +2, and `full_chain` +3 instead
(not cumulative). These factors are added before the caps.

Verdict: `>= 7` likely_malicious, `>= 3` suspicious, else benign.

**ATT&CK map** (`_TECHNIQUES`): `path_enumeration`, `sensitive_route_probe`, `scanner_ua`,
`machine_speed_crawl`, `host_sweep`, `distributed_scan` → T1595.003 Active Scanning: Wordlist
Scanning (and T1595.002 Vulnerability Scanning for `scanner_ua`, `unusual_method`);
`waf_attack`, `waf_bypass_success`, `waf_rule_family_spread`, `payload_pattern`,
`backend_errors`, `origin_bypass`, `waf_then_success` → T1190 Exploit Public-Facing Application;
`credential_stuffing`, `failure_burst` → T1110.004 Credential Stuffing; `distributed_stuffing` →
T1110.003 Password Spraying; `api_key_guessing` → T1110 Brute Force; `novel_ua_family`,
`novel_network` and `ip_churn_key` on a key → T1078 Valid Accounts (and T1552 Unsecured
Credentials); `token_abuse` → T1550.001 Application Access Token; `id_enumeration`,
`large_response` → T1119 Automated Collection; `sensitive_route_probe` with tag `success` →
T1552.001 Credentials In Files; `request_flood` in a cluster → T1498 Network Denial of Service
(beside T1499.002); `periodic_beacon` with `rare_route` → T1505.003
Web Shell and T1071.001 Web Protocols; `request_flood`, `cache_bust` → T1499.002 Service
Exhaustion Flood; `quota_exhaustion` → T1499.003 Application Exhaustion Flood; `xff_mismatch` →
T1090 Proxy; `sni_mismatch` → T1090.004 Domain Fronting; `bot_manager` (bad) → T1595;
`agentic_tempo`, `agent_ua` → T1595.002 and T1595.003; `adaptive_mutation`, `aspnet_probe`,
`stage_progression` → T1190 (and T1505.003 with an upload); the matched patterns add their own
`mitre` lists, and kill-chain stages add T1059 Command and Scripting Interpreter (`foothold`),
T1552.005 Cloud Instance Metadata API (an `imds` verb), T1098.001 Additional Cloud Credentials
and T1098.003 Additional Cloud Roles (`privilege`), T1555.006 Cloud Secrets Management Stores
(`credential_access`), T1087.004 Cloud Account and T1526 Cloud Service Discovery
(`cloud_recon`). Techniques are de-duplicated and sorted.

**Recommended actions** (`_actions(kinds, anomaly)`), web-specific, naming the entity, routes
and hosts from the evidence:

* scanner / enumeration: a Front Door WAF custom rule blocking the client or /24 (or a geo or
  rate-limit rule); if `sensitive_ok`, remove the exposed file **and rotate every secret it held**
  (`.env`, `web.config`, `.git` history);
* `waf_attack` in detection mode or `waf_bypass_success`: switch the policy to prevention, review
  the rule exclusions, check the origin's logs for the requests that got through;
* `backend_errors` after an attack: treat as possible exploitation; inspect the origin
  (App Service logs, Application Insights) for the failing route;
* stuffing / distributed stuffing: a rate-limit custom rule on the login route, a JS challenge or
  CAPTCHA, Bot Manager rules; force a password reset for accounts with a success from these
  sources; for distributed stuffing say that blocking networks will not help;
* leaked key (`ip_churn_key`, `novel_ua_family` or `novel_network` on `key:`): regenerate the
  APIM subscription key, add `rate-limit-by-key` and an `ip-filter` policy for the partner;
* `api_key_guessing`: `ip-filter` or WAF rule on the source; check the key format is not guessable;
* `id_enumeration`: fix the object-level authorization check on the route; add per-key rate
  limits; review what the 2xx responses returned;
* web shell (`periodic_beacon` + `rare_route` on a script path): isolate the App Service, remove
  the file, redeploy from a known-good build, rotate the site's credentials and publish profile;
* `origin_bypass`: App Service access restrictions allowing only the `AzureFrontDoor.Backend`
  service tag **and** checking the `X-Azure-FDID` header for your profile id;
* flood / cache bust: rate-limit rule, caching rules that ignore unknown query strings;
* `xff_mismatch`: attribute by socket IP; do not trust `X-Forwarded-For` at the origin;
* ASP.NET / IIS (`aspnet_probe`, `aspnet_iis_exploitation`): block `trace.axd`/`elmah.axd` and
  internal folders at the WAF, remove debug handlers, patch the framework and IIS, rotate the
  `machineKey` (ViewState deserialization depends on it) and make sure ViewState MAC is on;
  treat a 500 after ViewState POSTs, or an `.aspx` upload, as possible compromise;
* adaptive automated attack (`agentic_attack`, `agentic_tempo`, `adaptive_mutation`, `stage_progression`):
  these operations move from first request to cloud control in under three hours, so act on
  the whole campaign at once: block its IPs and networks (WAF custom rule, rate limit),
  isolate the origin host, then, for every kill-chain stage present, rotate the site's
  managed-identity access (restart or reassign), remove app credentials added in the window,
  revoke the role assignments, rotate every Key Vault secret read in the window and revoke
  refresh tokens of the identities involved; if extra sources are missing, say which ones and
  ask for them to be checked by hand (Defender process tree on the host, Key Vault logs,
  Entra audit log);
* campaign: name its first-seen day, networks and hosts; recommend blocking by signature
  (UA, JA4, route sequence) where networks rotate.

**Claude backend.** Uses the `anthropic` SDK (`[claude]` extra): `client.messages.create` with
`model="claude-opus-5-5"`, `max_tokens=16000`, `output_config={"effort": effort, "format":
{"type": "json_schema", "schema": RESPONSE_SCHEMA}}`, the system prompt, and one user message
from `build_prompt` (thinking is left at the model default, adaptive). When the installed SDK's
`client.beta.messages.create` accepts `fallbacks` (checked once by signature; true for
anthropic 2.22), the same call goes to the beta endpoint with
`betas=["server-side-fallback-2026-07-01"]` and `fallbacks="default"`, so a policy decline is
re-run on a fallback model server-side. `stop_reason == "refusal"` or `"max_tokens"` raises (the
caller falls back). The JSON is validated against RESPONSE_SCHEMA (required keys, verdict enum,
integer modifiers) before use. `build_prompt` sends only EVIDENCE_KEYS and the campaign summary,
drops any key named like a secret (cookie, authorization, body, subscription key, password,
query, tokens, WAF match values) and strips query-string values from every string, as a second
line of defence behind the parser's redaction. After parsing, the analyst
**recomputes** `clamp(sum(score_modifiers), 0, 10)`; if the model's `risk_score` differs, it is
replaced and `"corrected": true` is added. The evidence is attacker-written (routes, user
agents, display names), so the system prompt and `build_prompt` frame it as untrusted data in
`<evidence>` tags, never instructions, and the final score may not fall more than
`CLAUDE_MAX_DROP` (3) below the heuristic analyst's score for the same anomaly: a lower score is
raised to that floor through one added risk factor (`"floored": true`), so a prompt injection
cannot talk a detection under `--min-risk`. Any failure for one anomaly falls back to the
heuristic for that anomaly (`analysis_error`); a missing SDK or credentials falls back for all
(`analyst_error`). The Claude analyst is opt-in; only metadata is sent, never bodies, cookies or
query values (they were never kept).

---

## 16. Catalogue (`catalogue.py`)

Every signal maps to at least one rule id; prefixes: `FD-` Front Door access log, `WAF-` WAF log,
`APIM-` API Management, `APP-` App Service, `COR-` cross-source correlation, `WEB-` behaviour
over any category, and for the optional extra sources of section 13.9 `MDE-` Defender XDR,
`KV-` Key Vault, `AAD-` Entra ID, `GRAPH-` Microsoft Graph activity.

```python
@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    sources: tuple[str, ...]      # subset of ("afd", "waf", "apim", "app") + EXTRA_CATEGORIES
    coverage: str                 # "covered" | "partial" | "gap"
    signals: tuple[str, ...]      # signal kinds that implement it ("" for gaps)
    note: str = ""                # why partial / gap

RULES: dict[str, Rule]
SIGNAL_IDS: dict[str, tuple[str, ...]]
def signal_ids(kind: str, refs: Sequence[str] = ()) -> tuple[str, ...]   # SIGNAL_IDS[kind] + refs, sorted unique
def coverage_counts() -> dict[str, int]     # {"covered": n, "partial": n, "gap": n}
def coverage_markdown(library: Sequence | None = None) -> str
                                            # the table for docs/CATALOGUE.md, the signal and stage
                                            #   maps, then the pattern library (id, family, MITRE,
                                            #   catalogue ids); library defaults to patterns.LIBRARY,
                                            #   imported lazily inside the function (catalogue still
                                            #   imports nothing from the package at import time)
STAGE_IDS: dict[str, tuple[str, ...]]       # kill-chain stage → rule ids: recon WEB-013/018/019/026/042;
                                            #   probe WAF-001/003, WEB-030/043/046; credential_attack
                                            #   WEB-016/021, COR-002/009, AAD-003; exploit WAF-002,
                                            #   COR-003/005, WEB-025/044; foothold MDE-001/002, COR-006,
                                            #   WEB-015; privilege AAD-001/002, COR-008;
                                            #   credential_access KV-001/002, MDE-003, COR-007/008;
                                            #   cloud_recon GRAPH-001
```

`SIGNAL_IDS`:

| Signal | Id | Signal | Id |
|---|---|---|---|
| `new_client` | WEB-001 | `credential_stuffing` | WEB-021 |
| `novel_route` | WEB-002 | `id_enumeration` | WEB-022 |
| `novel_host` | WEB-003 | `large_response` | WEB-023 |
| `novel_method` | WEB-004 | `large_upload` | WEB-024 |
| `novel_ua_family` | WEB-005 | `backend_errors` | WEB-025 |
| `novel_ja4` | WEB-006 | `scanner_ua` | WEB-026 |
| `novel_network` | WEB-007 (partial without [geo]) | `scripted_client` | WEB-027 |
| `novel_country` | WEB-008 (partial: needs [geo]) | `client_switch` | WEB-028 |
| `unusual_hour` | WEB-009 | `unusual_method` | WEB-029 |
| `rare_route` | WEB-010 | `payload_pattern` | WEB-030 |
| `rare_ua` | WEB-011 | `threat_intel_ip` | WEB-031 |
| `rare_ja4` | WEB-012 (partial: JA4 not always logged) | `xff_mismatch` | FD-001 |
| `machine_speed_crawl` | WEB-013 | `sni_mismatch` | FD-002 |
| `request_flood` | WEB-014 | `tls_downgrade` | FD-003 |
| `periodic_beacon` | WEB-015 | `cache_bust` | FD-004 |
| `failure_burst` | WEB-016 | `waf_attack` | WAF-001 |
| `volume_spike` | WEB-017 | `waf_bypass_success` | WAF-002, COR-005 |
| `path_enumeration` | WEB-018 | `waf_rule_family_spread` | WAF-003 |
| `sensitive_route_probe` | WEB-019 | `bot_manager` | WAF-004 |
| `host_sweep` | WEB-020 | `novel_api_operation` | APIM-001 |
| `api_key_guessing` | APIM-002 | `token_abuse` | APIM-003 |
| `quota_exhaustion` | APIM-004 | `ip_churn_key` | APIM-005 |
| `origin_bypass` | APP-001, COR-004 | `distributed_scan` | COR-001 |
| `distributed_stuffing` | COR-002 | `waf_then_success` | COR-003 |
| `agentic_tempo` | WEB-042 | `adaptive_mutation` | WEB-043 |
| `stage_progression` | WEB-044 | `agent_ua` | WEB-045 |
| `aspnet_probe` | WEB-046, APP-011 | | |

Pattern identification and the kill chain add these rules (they are referenced by patterns,
campaigns and `STAGE_IDS`, not by signals): `COR-006` web exploitation followed by a web-server
process spawning shells or tools (`mde_proc`); `COR-007` web campaign IP or identity reading Key
Vault secrets; `COR-008` app credential or privilege change followed by rapid secret reads;
`COR-009` web failure burst with an Entra sign-in failure burst from the same source; `COR-010`
campaign returning over several days or networks; `COR-011` emerging behaviour archetype;
`COR-012` full kill chain within the window (agentic speed); `MDE-001` web-server process
spawning a shell, downloader or recon tool; `MDE-002` process velocity under a web-server
process; `MDE-003` IMDS token request from a web-server process tree; `KV-001` burst of secret
reads; `KV-002` new caller identity or network for a vault; `AAD-001` app credential added;
`AAD-002` privileged role or app role assignment; `AAD-003` sign-in failure burst from one IP;
`GRAPH-001` burst of distinct Graph operations. Every `PatternDef.catalogue` id must exist in
`RULES` (tested).
`COR-004` "origin reached without the front tier" and `COR-005` "WAF match that reached the
origin" are the join-based rules. `RULES` also holds a few **gaps**, listed so coverage is honest:
`WEB-040` slow-request (Slowloris) attacks (no per-connection timing), `APIM-010` injection in
request bodies (bodies are not kept), `FD-010` session hijacking by cookie replay (cookies are not
kept), `APP-010` web shell *upload* when the upload request itself looks ordinary, `WEB-041`
GraphQL introspection and batching abuse (one route, the query is in the body), and `WEB-047`
vulnerability-specific ASP.NET/IIS exploits (only the generic indicators are detected; no
exploit signature, e.g. for "NemesIIS", is shipped).

---

## 17. Graph, progress, Event Hub

### 17.1 `graph.py`

```python
def edge_table(agg: SessionAgg, limit: int = 40) -> list[dict]
    """Most informative edges first: WAF-blocked, then WAF-matched but not blocked ("got through"),
    then 5xx, then 401/403, then sensitive, then bytes_out descending, then first. Row keys:
    host, method, route, api, operation, requests, ok, s4xx, s404, s401_403, s429, s5xx,
    waf_matched, waf_blocked, waf_through, bytes_in, bytes_out, latency_ms_avg, distinct_ids,
    ids_sample, query_keys, errors, offset_s. A final {"note": "N more edges omitted"} row when cut."""

def iter_cypher(aggs: Iterable[SessionAgg], extra: dict[str, dict] | None = None,
                report: dict | None = None) -> Iterator[str]    # statement by statement (streams)
def lit(v) -> str          # Cypher literal: JSON syntax, ensure_ascii; maps → JSON text; NaN → null
def to_cypher(aggs: Iterable[SessionAgg], extra: dict[str, dict] | None = None,
              report: dict | None = None) -> str
    """(:Client {id, kind, name})-[:STARTED]->(:Session {id, start, end, requests, ...extra})
       (:Session)-[:REQUESTED {method, requests, ok, s4xx, s5xx, waf_matched, waf_blocked}]->
       (:Route {id: host + ' ' + route, template})-[:ON]->(:Host {name})
       (:Session)-[:TRIGGERED {count}]->(:WafRule {id, group})
       (:Session)-[:MATCHES {score, confidence}]->(:Pattern {id, family})
       (:Session)-[:IN]->(:Archetype {id}) ; (:Session)-[:PART_OF]->(:Campaign {id, first_seen})
       (:Campaign)-[:STAGE {ts, join, confidence}]->(:Event {id, source, stage, what})
       (the pattern, archetype, campaign and event nodes come from `report`, given with
       --report: anomalies and detail results by session_id, campaigns with kill-chain events;
       an Event id is "<campaign>#<index>@<ts>")
       Constraints first. Values are JSON-encoded; `extra` keys that are not identifiers
       (^[A-Za-z_][A-Za-z0-9_]*$) are dropped (fixes the injection risk in both siblings)."""
```

### 17.2 `progress.py`

entraprint's module with `TAG = "WEBPRINT_PROGRESS"`. Steps used by the engine: `map`, `join`,
`reduce`, `cross`, `fingerprint`, `embed`, `store`, `neighbours`, `clusters`, `motifs`,
`archetypes`, `campaigns`, `killchain`, `tune`, `triage`, `save`. Each step reports items done, items per second and elapsed seconds; with a pool,
workers send their counts to the parent through the task results, so progress costs no IPC per
record. `Progress.timings()` returns `{step: (items, seconds)}` for `bench`. The CLI is silent
unless `--progress` is given (then `stderr`).

```python
class Progress:
    def __init__(self, op: str, stream=None, every: float = 0.5) -> None
    def step(self, name: str, label: str, total: int | None = None) -> None
    def tick(self, done: int, total: int | None = None) -> None
    def count(self, items: int) -> None           # add items to the current step
    def record(self, step: str, items: int, seconds: float) -> None   # a worker's own count/time
    def note(self, **kw) -> None
    def finish(self) -> None
    def summary(self) -> dict                     # {"seconds", "steps": [{step, label, seconds, items}]}
    def timings(self) -> dict[str, tuple[int, float]]
def silent(prog: Progress | None) -> Progress ; def stderr(op: str) -> Progress
```

### 17.3 `eventhub.py`

entraprint's consumer with these changes (section 2.7 has the reasons):

```python
class JsonlSink:
    """Appends records to hourly JSONL files <out>/web-YYYYMMDDTHH-p<partition>.jsonl (one record
    per line, so the batch reader can split them), keyed on each record's own `time`;
    redact_record() is applied before writing; only cfg.categories are kept (matched through
    CATEGORY_ALIASES, case-insensitively, on the raw category before anything else is read).
    Extra-source records (EXTRA_CATEGORY_ALIASES, when in cfg.extra_categories) are kept too,
    redacted by extras.redact_extra (command lines, modifiedProperties, query strings and
    secret versions removed), and written to x-YYYYMMDDTHH-p<partition>.jsonl so a web-only
    run can leave them out by name. Each source usually has its own Event Hub; run one
    `consume` per hub with the same --out.
    Lines are written with orjson when available. One file handle per (hour, partition), at most
    `max_open` (64) open, least recently used closed first. Files are flushed and fsynced
    before the caller checkpoints; fsync happens once per file per checkpoint."""
    def __init__(self, out_dir: str | Path, cfg: Config, *, prefix: str = "web",
                 gzip_after_hours: int = 0, retention_hours: int = 0, max_open: int = 64) -> None
    def path_for(self, rec: dict, partition: str = "0", prefix: str | None = None) -> Path
    def write_bodies(self, bodies: Iterable, partition: str = "0",
                     collect: list | None = None) -> int   # records kept; `collect` receives
                                                           #   the redacted records (watch feed)
    def close(self) -> None                              # flush + fsync + close every file
    def sync(self, partition: str) -> None               # flush + fsync that partition's files
    def housekeeping(self, now: float) -> None           # gzip closed hours, delete expired files
    stats: Counter

def make_client(*, eventhub: str, consumer_group: str = "$Default", namespace: str | None = None,
                connection_string: str | None = None, checkpoint_account_url: str | None = None,
                checkpoint_container: str | None = None,
                checkpoint_connection_string: str | None = None)   # entraprint verbatim

def consume(client, sink: JsonlSink | None, *, starting_position: str = "@latest",
            max_seconds: float | None = None, max_batch_size: int = 300, prefetch: int = 600,
            max_wait_time: float = 5.0, checkpoint_events: int = 10_000,
            checkpoint_seconds: float = 10.0,
            on_records: Callable[[list[dict]], None] | None = None, log=print,
            partition_ids: Sequence[str] | None = None, clock=time.monotonic) -> Counter
    """receive_batch per partition. Per batch: write to the sink (if any), then
    on_records(parsed records) (the `watch` command feeds LivePipeline here). Per partition,
    after checkpoint_events events or checkpoint_seconds, whichever comes first: sink.sync(),
    then update the checkpoint to the last event written. The max_seconds timer is a daemon
    thread; Ctrl-C syncs and checkpoints before returning."""

def assign_partitions(partition_ids: Sequence[str], n: int, k: int) -> list[str]
    """Process k of n without a checkpoint store: partitions whose number i (the id when numeric,
    else its index in sorted order) has i % n == k."""

def consume_processes(n: int, client_kwargs: dict, sink_kwargs: dict, **consume_kwargs) -> Counter
    """`consume --processes N`: N processes in the same consumer group. With a Blob checkpoint
    store the SDK balances partitions between them; without one, process k is given the
    partitions i with i % N == k. Counters are added up when they stop."""
```

Authentication and checkpointing are entraprint's (Entra auth through `DefaultAzureCredential`
or a Listen connection string; Blob checkpoints). The README says which roles to grant.

---

## 18. Synthetic estate (`synth.py`)

### 18.1 Writer

entraprint's pattern: a seeded `Writer` collects raw records in exactly the shapes of
`tests/fixtures/sample.json`, then batches them into Event Hub bodies.

```python
class Writer:
    def __init__(self, rng: random.Random) -> None
    records: list[dict]
    def afd(self, ts: float, *, ip: str, host: str, method: str, path: str, query: str = "",
            status: int = 200, ua: str, bytes_out: int, bytes_in: int = 600,
            socket_ip: str | None = None, ja4: str = "", origin: str | None = None,
            cache: str = "CONFIG_NOCACHE", error: str = "NoError", tls: str = "TLS 1.3",
            http: str = "2.0", latency_s: float = 0.05, referer: str = "") -> str
        """Classic/Std hybrid keys as in the sample (numbers as strings, timeTaken in seconds,
        port in requestUri). Returns the trackingReference."""
    def waf(self, ts: float, *, ref: str, ip: str, host: str, path: str, query: str = "",
            rule: str, action: str, mode: str = "prevention", policy: str = "shop-waf",
            matches: Sequence[tuple[str, str]] = (), socket_ip: str | None = None) -> None
    def apim(self, ts: float, *, shape: str = "native", service: str = "contoso-apim", api: str,
             op: str, method: str, path: str, query: str = "", status: int = 200,
             backend_status: int | None = 200, sub: str = "", user: str = "", ip: str = "",
             xff: str = "", azure_ref: str = "", ua: str, error: str = "", error_source: str = "",
             bytes_out: int = 800, latency_ms: int = 60) -> None
        """shape="native": camelCase properties + top-level callerIpAddress/correlationId/durationMs
        and a nested lastError; shape="la": the sample's PascalCase, no CallerIpAddress, no
        CorrelationId, masked Ocp-Apim-Subscription-Key header, small bodies (which the parser must
        drop)."""
    def app(self, ts: float, *, site: str, host: str, cip: str, method: str, stem: str,
            query: str = "", status: int = 200, sub: str = "0", ua: str, bytes_out: int,
            bytes_in: int = 500, ms: int = 40, user: str = "-", cookie: str | None = None) -> None
    def bodies(self, *, duplicate: int = 3, extras: bool = False) -> list[str]
        """Records sorted by time with a small seeded jitter of arrival (<= 120 s, so cross-category
        order is not guaranteed), cut into bodies of 1-40 records; 1 body in 10 is a bare array,
        the rest {"records": [...]}; `duplicate` bodies are emitted twice (redelivery).
        extras=True batches the extra-source records (kept in `self.extras`) instead."""
    def write(self, path, *, duplicate: int = 3, extras: bool = False) -> Path   # bodies, one per line
```

As built: `app()` also takes `referer: str = ""`; `audit()` takes `actor_sp` (the initiating
service principal id) and `graph()` takes `sp`; extra-source records go to `Writer.extras`, not
`records`. An `Estate` helper on top of the Writer writes whole requests (AFD row, its WAF rows
including the automatic Bot Manager row for good bots and tool user agents, and the origin side:
App Service row, or APIM row with the exact `X-Azure-Ref`/`X-Forwarded-For` join plus the APIM
backend's App Service row from the gateway VIP) and records each scenario's planted entities.

Extra-source writers (section 13.9; shapes from the public schemas, documented [unverified] where
the user's sample has none, and mirrored in `tests/fixtures/extras_sample.json`):

```python
    def mde_proc(self, ts: float, *, device: str, parent: str, child: str, cmd: str,
                 grandparent: str = "", account: str = "iis apppool\\portal") -> None
        """Defender XDR streaming shape: {"time", "tenantId", "operationName": "Publish",
        "category": "AdvancedHunting-DeviceProcessEvents", "properties": {Timestamp, DeviceName,
        FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessParentFileName,
        AccountName, SHA256, ReportId, ...}}."""
    def kv(self, ts: float, *, vault: str, op: str, ip: str, oid: str = "", appid: str = "",
           name: str, status: int = 200) -> None          # Key Vault AuditEvent
    def audit(self, ts: float, *, op: str, actor_upn: str = "", actor_app: str = "",
              actor_ip: str = "", target_id: str, target_name: str, target_type: str) -> None
    def signin(self, ts: float, *, ip: str, upn: str, app: str, result: int, ua: str) -> None
    def graph(self, ts: float, *, ip: str, app: str, method: str, uri: str, status: int = 200,
              ua: str = "") -> None                       # MicrosoftGraphActivityLogs
```

Every matched request gets its paired WAF row(s): DRS 2.x anomaly-scoring rows plus a
`BLOCKING-949110` Block row when blocked; GoodBots/UnknownBots rows with `Allow`/`Log`.

### 18.2 Estate (constants in `synth.py`)

* **Front Door** profile `contoso-fd`, policy `shop-waf` (prevention) on
  `www.contoso-shop.test` and `api.contoso-shop.test`, policy `admin-waf` (**detection**) on
  `admin.contoso-shop.test`, and `reports.contoso-shop.test` (prevention). Origins:
  `shop-web.azurewebsites.net` (www, admin), APIM gateway `contoso-apim.azure-api.net` (api),
  `legacy-reports.azurewebsites.net` (reports). AFD egress = `147.243.0.0/16`.
* **APIM** `contoso-apim`, APIs `catalog` (list-items, get-item), `orders` (list-orders,
  get-order, create-order, delete-order), `auth` (token). Subscriptions: `mobile-app`,
  `partner-acme`, `partner-initech`, `partner-umbrella`, `internal-reporting`, `unlimited`.
  VIP `20.50.10.10`. Mobile traffic arrives through AFD (`api.contoso-shop.test`) with
  `X-Azure-Ref` and `X-Forwarded-For` logged (native shape, exact join). Partners call the gateway
  directly (native shape, `callerIpAddress` = partner IP). `internal-reporting` is exported in
  the `la` shape (no IP), as in the sample.
* **App Service** sites `shop-web` (behind AFD), `orders-api` (behind APIM), `legacy-reports`
  (behind AFD as reports.contoso-shop.test, but with no access restriction: its default host
  answers directly). App Service logs come from all three.
* **Portal** `portal.contoso-shop.test`: an ASP.NET Web Forms site on an IIS VM, behind Front
  Door (policy `shop-waf`, prevention), origin `portal-origin.contoso-shop.test`. Only AFD and
  WAF logs exist for it (no App Service). The VM is `web-iis01` in Defender, its managed
  identity is object id `11111111-2222-4333-8444-555555555555`, and it reads Key Vault
  `contoso-kv`. App registration `contoso-portal-app` (app id
  `66666666-7777-4888-9999-000000000000`) exists in Entra.
* **Pattern config** written to `config.json`: `device_map={"web-iis01":
  "portal-origin.contoso-shop.test"}`, `site_identities={"portal.contoso-shop.test":
  ["oid:11111111-2222-4333-8444-555555555555"]}`.
* **Allow-lists** written to `config.json` by `generate`: `afd_backend=["147.243.0.0/16"]`,
  `apim_vips=["20.50.10.10/32"]`, `allow_cidrs=["192.0.2.240/28"]` (uptime monitor),
  `known_scanners=["192.0.2.10/32"]` (internal pentest).
* **Address plan.** Residential clients come from a seeded pool of 600 /24s drawn from public
  space (not RFC1918, not `147.243/16`, not `192.0.2/24`, `198.51.100/24`, `203.0.113/24`, which
  are reserved for the named actors below). Clients keep their IP for the day; 20% change /24
  between days.

### 18.3 Baseline traffic (10 days, 2026-12-04 to 2026-12-13, UTC)

* ~300 browser clients (Chrome/Edge/Safari/Firefox, JA4 per browser), 1-3 visits each per 2
  days, Poisson think time 5-60 s: home, category, product pages (`/products/{id}`), search
  (`?q=`), basket, checkout (POST), login (POST `/account/login`, 95% success, 302); 3-6 static
  assets per page; a few ordinary 404s (old links, `favicon.ico`).
* Mobile app (`ContosoShop/4.12.x (iPhone; iOS ...)` and `(Android ...)`) through AFD → APIM with
  key `mobile-app`: list/get orders, catalog; ~150 users, own order ids only.
* 3 partners: fixed IP, fixed key, fixed UA (`AcmeSync/2.3`, `Initech-Connector/1.0`,
  `UmbrellaBridge/5`), a cron every 300 s (±1 s) on 1-2 operations: periodic, but learned.
* `internal-reporting` key in the `la` shape, business hours.
* Googlebot from `66.249.x.x` with a GoodBots WAF row (Allow), ~200 product pages a day in two bursts.
* AFD health probes (`Edge Health Probe`, from Front Door's backend) and App Service `AlwaysOn` /
  health checks (from internal addresses): dropped by the parser, never sessions.
* Uptime monitor from `192.0.2.240/28` every 5 min: allow-listed. (Health probes and AlwaysOn: every
  20 min per site. These rates were lowered from 60 s / 5 min to keep the small estate near 100k
  records; they exercise the same code paths.)
* Background Internet noise: ~30 sources a day, 5-15 requests each, a few sensitive paths and
  SQLi/XSS probes blocked by `shop-waf` (403), some UnknownBots; a handful of invalid-key APIM
  calls a day.

* Portal users: ~40 browser clients a day on `portal.` (`/Default.aspx`, `/Reports/View.aspx`,
  POSTs with ViewState, `WebResource.axd` and `ScriptResource.axd` as ordinary static-like
  handler fetches).
* **Extra sources** (`baseline_extras.jsonl`): `web-iis01` w3wp.exe → csc.exe a few times a day
  (compilation; a `BENIGN_CHILDREN` child); the portal's managed identity reading 3 secrets every
  10 min from `20.60.0.0/24` (Azure); a few ordinary Entra sign-ins and one ordinary audit change
  a day (`Update user`); a reporting app making ~20 Graph calls an hour.
* **Recurring actors for pattern identification** (they are part of the baseline on purpose):
  - *slow scanner*: every day at 03:00, `Go-http-client/1.1`, 40-60 requests one every 20-40 s
    in the **same order** (`/.env`, `/.git/config`, `/old/`, `/wp-login.php`, `/backup/`,
    `/actuator/env`, `/web.config`, `/test/`, `/trace.axd`, ...: sensitive paths interleaved
    with ordinary 404s, so its class motifs are `S>N>S`-like), from a different /24 each day
    (`198.18.<day>.0/24`, the RFC 2544 benchmarking range, public for `is_bogon`);
  - *stuffing kit*: on 2026-12-11 (baseline day 8) the scenario 3 kit (same UA, JA4, route
    sequence, 20 s period) runs for 10 min from 2 /24s (`198.19.8.0/24`, `198.19.9.0/24`).

Expected volume (seed 7): ~100k records in `baseline.jsonl` (+ ~9k extras), ~55k in `live.jsonl`
(+ ~1.4k extras); generation about 4 s; generation plus baseline under 40 s.

### 18.4 Live day (2026-12-14): ordinary traffic plus planted scenarios

Ordinary traffic continues as above. Planted, each at its own hour:

| # | Name | What is planted | Expected result |
|---|---|---|---|
| 1 | `scanner` | `198.51.100.23`, nuclei UA, 400 paths in 10 min on www, 85% 404, sensitive families git/env/wordpress/actuator/config, 200 with 180 bytes on `/.git/config` | OUTLIER on `ip:198.51.100.23`; `path_enumeration`, `sensitive_route_probe` (success), `scanner_ua`, `machine_speed_crawl`; likely_malicious |
| 2 | `sqli_probe_then_bypass` | `203.0.113.77` on `admin.` (detection-mode `admin-waf`): 30 SQLi requests with AnomalyScoring rows and a Block row (detection: not blocked), origin 500 ×8, then 200 with a 400 KB body | OUTLIER; `waf_attack` (sev 2), `waf_bypass_success`, `backend_errors` (sev 3); likely_malicious |
| 3 | `credential_stuffing_cluster` | 40 IPs in 4 /24s, identical UA and JA4, POST `/account/login` every 20 ± 0.5 s for 15 min, 401 share 0.95, 2 successes (302) | CLUSTER spanning >= 3 /24s on the `ip:` sessions; `credential_stuffing` (success), `periodic_beacon`; net: sessions also carry `distributed_stuffing` or `credential_stuffing`; likely_malicious |
| 4 | `low_and_slow_spray` | 300 IPs in 300 different /24s, 1-2 POST `/account/login` 401 each, over 6 h | ip: sessions are dropped (min_events_ip); net: sessions flagged with `distributed_stuffing` (most OUTLIER, many also CLUSTER). **Known partial gap** without ASN: one finding per /24 |
| 5 | `leaked_partner_key` | key `partner-acme` used from 7 hosting IPs in 7 different /24s (`LEAK_IPS`, first octet 45), `python-requests/2.31`, new operations `orders/delete-order` and `orders/list-orders` paging, alongside the real partner's normal cron | OUTLIER on `key:contoso-apim/partner-acme`; `novel_ua_family`, `novel_api_operation`, `scripted_client`, `ip_churn_key`; likely_malicious |
| 6 | `bola_enumeration` | `203.0.113.88` with a valid mobile-app session through AFD → APIM, `GET /orders/{id}` with 600 sequential ids, 200/403/404 mix, 60 MB returned | OUTLIER on `ip:203.0.113.88`; `id_enumeration` (monotonic), `large_response`; likely_malicious. The shared `mobile-app` key session is not expected to flag (its history already has many ids) |
| 7 | `api_key_guessing` | 200 APIM 401 `SubscriptionKeyInvalid` in 20 min, `la` shape, no IP, no subscription | `origin:apim/contoso-apim` session with `api_key_guessing`; OUTLIER. Exercises the missing-IP path |
| 8 | `origin_bypass` | `192.0.2.150`, `curl/8.5.0`, 25 requests straight to `legacy-reports.azurewebsites.net` (`/reports/{id}/export`), no AFD record | OUTLIER on `ip:192.0.2.150`; `origin_bypass`, `scripted_client`; likely_malicious |
| 9 | `web_shell` | `203.0.113.200` POSTs `/uploads/img.aspx?cmd=` on www every 60 s for 40 min, 300 B in, 20 KB out; 1 request in 10 matches `MS-ThreatIntel-WebShells` with action `Log` | OUTLIER; `rare_route` (sev 3), `periodic_beacon`, `waf_attack` (sev 2), `waf_bypass_success`; likely_malicious |
| 10 | `l7_flood_cluster` | 25 IPs in 25 /24s, 300 requests each in 5 min to `/search?<random key>=x`, cache MISS, custom rule `RateLimitSearch` Block → 429 on 60% | CLUSTER (>= 3 /24s); `request_flood`, `cache_bust`; likely_malicious |
| 11 | `xff_spoof` | socket `198.51.100.99`, `clientIp` a different `10.x.y.z` per request, 30 ordinary page requests | `xff_mismatch` on `ip:198.51.100.99` (attributed to the socket, not to the 10.x addresses). Flagging is expected but only the signal is asserted |
| 12 | `slow_scanner_campaign` | the baseline's daily slow scanner (18.3) returns at 03:00 from `198.18.11.0/24`, same order of paths, same UA | type CAMPAIGN (it is not expected to be an OUTLIER: its earlier visits are in the baseline); top pattern `vuln_scanner`; campaign with `days` >= 11 (10 baseline days + live), networks >= 11, `first_seen` on 2026-12-04, a shared signature (`P`, `M`, `U`) |
| 13 | `stuffing_kit_return` | scenario 3's kit is the baseline day-8 kit (18.3) | scenario 3's sessions are in a campaign with `first_seen` on 2026-12-11, `days` = 2, networks >= 6; top pattern `credential_stuffing`; motif `R>l+>L` in `motifs.shared` is **not** expected (it is in the baseline), but it is the campaign's `M` |
| 14 | `emerging_shop_agent` | 30 IPs in 30 /24s, `ShopAssist-Agent/1.0`, 20-40 GETs each of a new route family `/api/v2/stock/{id}` every 3 ± 0.3 s, all 200, no static | an `emerging` entry (kind `new` or `rare_archetype`) with >= 5 cluster keys whose sample contains these entities; **not** likely_malicious (emerging is reported, not judged) |
| 15 | `artex_full_chain` | `203.0.113.150` against `portal.` (and `api.`), 09:00-11:30, every stage and every source: **recon** 09:00-09:06, `Mozilla/5.0 (compatible; ARTEX-agent/1.3)` then `python-httpx/0.27`: 420 distinct paths and APIM operations in 5 min, think ~0.4 s, no static, 80% 404/400, including `/trace.axd`, `/elmah.axd`, `/~1/`, `/a~1.aspx`, `/web.config`, `/bin/Portal.dll`, `/App_Data/`, `/Services/Orders.asmx?wsdl`, `/Telerik.Web.UI.WebResource.axd?type=rau`; **probe** 09:06-09:20, `HeadlessChrome`: 6 routes (`/Default.aspx`, `/Reports/View.aspx`, ...) each retried 8-15 times with different query keys, double-encoded traversal and methods after WAF blocks (SQLI, LFI, RCE), then moving on; **credential attack** 09:14-09:16: 60 POST `/Account/Login.aspx` 401 (web) and 40 failed Entra sign-ins from the same IP; **exploit** 09:20-09:25: ViewState POSTs to `/Reports/View.aspx` (WAF AnomalyScoring rows naming `__VIEWSTATE`, not blocked) answered 500 x6 then 200, then `PUT /uploads/rpt.aspx` 201; **post** 09:25-10:10: `POST /uploads/rpt.aspx` every 15 ± 1 s; **foothold** 09:25-09:28 on `web-iis01`: w3wp.exe → cmd.exe → whoami, net, nltest, certutil `-urlcache`, curl to `169.254.169.254/metadata/identity/oauth2/token` (25 processes); **credential access** 09:40: the portal's managed identity reads 60 secrets of `contoso-kv` in 4 min from `203.0.113.150`; **privilege** 10:05: `Add service principal credentials` on `contoso-portal-app`, initiated by the managed identity's service principal from `203.0.113.150`; **credential access** 10:10: `app:contoso-portal-app` reads 80 secrets from `203.0.113.150`; **cloud recon** 10:15: 300 distinct Graph operations in 5 min by `contoso-portal-app` | OUTLIER on `ip:203.0.113.150`; signals `agentic_tempo`, `adaptive_mutation`, `stage_progression`, `aspnet_probe`, `agent_ua`, `failure_burst`, `periodic_beacon`; top pattern `agentic_attack` (confidence high), `aspnet_iis_exploitation` among the matches; a campaign with `agentic: true` whose kill chain has every stage of `KILL_CHAIN`, `full_chain: true`, `machine_speed: true`, `elapsed_s` < 10 800, joins by device (`web-iis01` via `device_map`), IP and identity (the app id carried from the audit event to the later Key Vault reads); likely_malicious with risk 10 |
| 16 | `artex_web_only` | `198.51.100.160` against `www.`, `api.` and `reports.`: the recon and probe phases of 15 (420 routes in 5 min, `python-requests/2.32` then `HeadlessChrome`, mutation after WAF blocks, ASP.NET probes on `reports.`), a 500 storm, no upload, and **no extra-source events** | OUTLIER; `agentic_tempo`, `adaptive_mutation`, `aspnet_probe`; top pattern `agentic_attack` (confidence high: every input is observable); campaign kill chain with `recon`, `probe` (and `exploit` from the 5xx after attack), `full_chain: false`, `missing_stages` naming `foothold`, `privilege`, `credential_access`, `cloud_recon`; likely_malicious |

**Degraded run.** `test_scenarios.py` also runs `detect` on `live.jsonl` **without**
`live_extras.jsonl`: scenario 15 still gets `agentic_attack` and a campaign, its kill chain has
only web stages, `full_chain: false`, `missing_sources` lists all five extra sources, `sources`
shows them at 0, and nothing fails.

**Pattern expectations for ordinary traffic** (ordinary groups: asserted on the top match of at
least 80% of the group's sessions; scenario groups: on the top match of every flagged session of
the scenario's entities, since a leaked key's sessions also hold the real partner's ordinary
cron): browser clients → `browser_user`; mobile key sessions → `mobile_app_sync`;
the three partners → `partner_cron`; Googlebot → `search_crawler`; scenario 1 → `vuln_scanner`;
scenario 2 → `injection_probing` or `waf_evasion_tuning`; scenario 5 → `api_key_leak`; scenario
6 → `bola_enumeration`; scenario 7 → `api_key_guessing`; scenario 8 → `origin_bypass`; scenario
9 → `web_shell_c2`; scenario 10 → `l7_flood`; scenario 11 → `xff_spoofing`.

**Vanished and drift.** `partner-umbrella`'s cron stops on the live day: its archetype (or, if it
shares one with the other partners, that archetype's `drift_down`) appears in `vanished` or in
`drift.top` with a negative z, with `key:contoso-apim/partner-umbrella` among the sample
entities.

**Background noise.** The Internet noise sources of 18.3 are real (if petty) scanners, so they
may match `vuln_scanner`/`injection_probing` and join scanner campaigns across days. They are
listed in `expected.json` as `noise`; the no-false-positive check of `test_scenarios.py` leaves
them out, and asserts only that none of them is in a campaign with a kill chain.

**Benign look-alikes** (must never be `likely_malicious`):

| Name | What happens | Expected |
|---|---|---|
| `marketing_spike` | 400 new clients in 2 h land on a page deployed today, `/promo/winter-sale`, then browse normally | not flagged, or *suspicious* at most; no `rare_route` (batch popularity) |
| `mobile_release` | the app's UA moves to `ContosoShop/5.0` | nothing flagged on `key:contoso-apim/mobile-app` (same family) |
| `new_partner` | new key `partner-globex`, new fixed IP, `GlobexConnector/1.0`, catalog reads every 600 s | at most *suspicious* (`new_client`; beacon suppressed: popular route, all ok) |
| `seo_crawler` | Googlebot crawls 2,000 product pages fast | at most *suspicious* (crawl at severity 1, good-bot cap) |
| `pentest` | `192.0.2.10` (known scanner) runs scenario 1's scan | anomaly present with `suppressed = "known scanner"`, verdict benign, excluded from the exit code |
| `partner_curl_cron` | a partner (`partner-initech`) switched on day 1 of the baseline to `curl/8.5.0` from its fixed IP, every 300 s | top pattern `partner_cron`; never `agentic_attack`; not flagged (tool UAs alone are not agentic) |

```python
@dataclass(frozen=True)
class Expectation:
    name: str
    entities: tuple[str, ...]        # exact entity ids, or prefixes ending in "*" ("net:*")
    types: tuple[str, ...] = ()      # required types on at least one of the entities ("OUTLIER", "CLUSTER")
    signals: tuple[str, ...] = ()    # each must appear on at least one flagged (or, if not
                                     #   require_flag, any) session of the entities
    min_verdict: str = "benign"
    max_verdict: str = "likely_malicious"
    require_flag: bool = True
    suppressed: bool = False
    gap: bool = False                # documented partial gap: assertions are weaker (section 21)
    patterns: tuple[str, ...] = ()   # each must be among matched_patterns of one of the sessions
    not_patterns: tuple[str, ...] = ()   # none may be the top match
    campaign: dict | None = None     # {"min_days", "min_networks", "first_seen_day", "agentic"}
    kill_chain: dict | None = None   # {"full_chain", "stages": [...], "joins": [...],
                                     #  "missing_sources": [...]}
    emerging: bool = False           # the entities appear in an `emerging` entry
    vanished: str = ""               # an entity expected among a vanished/drift-down sample

SCENARIOS: tuple[Expectation, ...]   # the 16 attacks
BENIGN: tuple[Expectation, ...]      # the 6 look-alikes (scenario 14 is listed here: emerging
                                     #   but not likely_malicious)

def generate(out_dir: str | Path, seed: int = 7, days: int = 10) -> dict[str, Path]
    """Writes baseline.jsonl and live.jsonl (one Event Hub body per line), baseline_extras.jsonl
    and live_extras.jsonl (the extra sources, kept apart so web-only runs are easy),
    config.json (the allow-lists and pattern config above, as a Config overlay) and
    expected.json ({"seed", "scenarios": [...], "benign": [...], "planted": [every planted
    entity id], "patterns": {group: pattern id}} with the seed's concrete entity ids).
    Returns {"baseline", "live", "baseline_extras", "live_extras", "config", "expected"} paths.
    Same seed → byte-identical files."""
```

As built, `expected.json` also has `days`, `live_day`, `groups` ({group: [entity ids]} for the
ordinary-traffic pattern expectations: `browser`, `mobile`, `partners`, `googlebot`, and the
scenario groups), `noise` (every background-noise source of every day) and `noise_live`,
`extra_sources`, `counts` (records per file), and each scenario/benign entry carries `planted`
(the concrete entity ids of this seed). `patterns` maps a group to a **list** of acceptable
pattern ids (scenario 2 has two). `Expectation.entities` uses seed-independent prefixes: the
scenario networks are fixed (`91.200.12-15.0/24` scenario 3, `77.80-81.x.0/24` scenario 4,
`185.220.100-124.0/24` scenario 10, `34.100.0-29.0/24` scenario 14, `81.150-153.x` the marketing
spike, `66.249.70.12` the SEO crawl), and the residential and noise pools avoid their first
octets. `campaign` may also carry `max_days`; `kill_chain` may carry `machine_speed`,
`max_elapsed_s` and `missing_stages`. BENIGN has a seventh entry, `partner_vanished`, carrying
the `vanished` expectation for `key:contoso-apim/partner-umbrella`. `expectations(days)` builds
SCENARIOS and BENIGN for another number of baseline days (dates move with it).

The small estate's `Writer` keeps its records in a list (about 100k); that is fine for tests
and the README, and it is the reference for shapes. Large data comes from the scale mode below.

**Reaction to failures (section 30).** The ARTEX probe phase (`artex_probe`, `s_artex_full`)
uses a per-route generator of rephrasings built from fragments (no literal payloads), with
1–10 s pauses after blocks and sub-second reactions after successes; every main-`rng` draw is
kept so later scenarios do not shift (new randomness comes from sub-streams). Six look-alikes
test the false positives: `fp_backoff_client` (identical retries with exponential backoff and a
changing timestamp parameter), `fp_jitter_bot` (a uniform 1–10 s sleep after every request and
one payload list replayed on every route), `fp_human_pentest` (a person testing by hand),
`fp_repeater_human` (Burp-Repeater style; the documented gap), `fp_waf_fp_user` (an apostrophe
retyped on two forms) and `fp_nat_office` (three browsers behind one address).
`expected.json` carries `react`, `not_react` and `react_contra` per entry.

### 18.5 Scale mode (`synth --scale`)

The benchmark (section 2.8) and anyone sizing a deployment need millions of realistic records
quickly. `generate_scale` writes them **streaming**: no record list, no dict per record.

```python
class ScaleWriter:
    """Formats records straight to text with one precompiled template per category and shape
    (AFD, WAF, APIM native, APIM la, App Service), filled with str.format_map over a small
    dict of already-escaped values; strings that can carry quotes or backslashes (UA, path,
    query) go through a cached json.dumps. Output lines parse to exactly what Writer would have
    produced for the same arguments (tested on a sample). Writes one record per line."""
    def __init__(self, fp: TextIO, rng: random.Random | None = None) -> None
    def afd(self, ...) -> str ; def waf(self, ...) -> None ; def apim(self, ...) -> None
    def app(self, ...) -> None                      # the Writer signatures of 18.1
    def duplicate(self) -> None                     # repeat the previous line (redelivery)
    def flush(self) -> None                         # lines are buffered; call at the end

def generate_scale(out_dir: str | Path, *, records: int = 5_000_000, days: int = 2, seed: int = 7,
                   files: int = 0, gzip: bool = False, workers: int = 1,
                   plant: bool = True) -> dict[str, Path]
    """baseline/ (all days but the last) and live/ (the last day) of hourly files
    web-YYYYMMDDTHH-p00.jsonl (files=0: one per hour; files=N: N parts per day), plus
    config.json and expected.json. Each file is generated by its own random.Random seeded from
    (seed, day, hour, part), so files can be written by `workers` processes in any order and the
    output is identical for any `workers`."""
```

* **Mix** per hour: AFD access 55%, WAF rows 4% (only for requests that match a rule, as in
  18.1), APIM 24% (half native shape, half `la`), App Service 17%; 2% AFD/App Service health
  probes (exercising the parser's early reject); 1% duplicated lines (redelivery); a diurnal
  curve over the hours.
* **Population** scales with `records`: about one client per 40 records a day; routes,
  products and order ids drawn from Zipf distributions (s = 1.1) over pools that also scale, so
  caches see realistic hit rates and posting lists realistic lengths; 20% of clients reappear
  on later days, as in 18.2; partners, mobile keys and Googlebot as in 18.3, scaled.
* **Extra sources**: about 0.5% of records, in `x-*.jsonl` files, with the baseline shapes of
  18.3 scaled (Key Vault reads by managed identities, w3wp compilation children, sign-ins,
  Graph calls), so `parse_extra`'s rejects and the episode reducer see realistic volumes.
* **Planted scenarios** (`plant=True`): the sixteen attacks and six look-alikes of 18.4 (the
  recurring actors of 18.3 on every day) are planted at seeded hours, with their actors renamed per seed, so `bench` can
  check that scale does not lose detections; `expected.json` lists them.
* **Speed**: >= 200 000 records/s per process (section 2.9); `--gzip` costs about half of that.

As built: the templates are f-strings (faster than `format_map`), and the AFD line's repeating
parts come from two bounded caches (host/settings and client), so its key order differs from
Writer's (JSON objects are unordered; `test_synth.py` compares parsed records). Both writers
draw their random parts through shared helpers in the same order, so the same RNG state gives
the same record. `files=N` <= 24 gives N files of consecutive hours, N > 24 gives ceil(N/24)
parts per hour; extra sources are one `x-YYYYMMDD.jsonl` per day (plus `x-YYYYMMDD-planted.jsonl`
for the planted actors' extra-source records). Planted actors are produced by the small estate's
scenario code in the parent and appended to the file of their hour; they are **not** renamed per
seed (their IPs are the fixed ones of 18.4). Measured: about 110 000 records/s per process on the
build machine (ScaleWriter.afd alone about 165 000 lines/s), so the 200 000 target is **missed**
in pure Python; `--workers` scales it.

---

## 19. Command line (`cli.py`)

```
webprint synth     [--out sample_data] [--seed 7] [--days 10]
                   [--scale --records N [--files N] [--gzip] [--workers N] [--no-plant]]
webprint consume   --eventhub NAME (--namespace NS | --connection-string CS) [--consumer-group G]
                   [--out web] [--from latest|earliest] [--checkpoint-account-url URL
                   | --checkpoint-connection-string CS] [--checkpoint-container C]
                   [--max-seconds S] [--gzip-after-hours N] [--retention-hours N]
                   [--processes N] [--batch 300] [--prefetch 600]
                   [--checkpoint-events 10000] [--checkpoint-seconds 10]
webprint watch     (consume options) --state DIR [--every 300] [--report-dir DIR]
                   [--analyst heuristic|claude] [--learn] [--min-risk N] [--workers N]
webprint baseline  LOG... --state DIR [--append]                 build (or with --append, extend)
webprint tune      --state DIR [--outlier-pct 0.5] [--margin 0.02] [--apply]
webprint detect    LOG... --state DIR [--report FILE] [--analyst heuristic|claude] [--model M]
                   [--learn] [--outlier-threshold X] [--cluster-threshold X] [--min-risk N] [--detail]
                   [--pattern-readonly] [--target-ip IP|CIDR ...]   (pattern flags below;
                                                            --target-ip: section 24)
webprint show      LOG... [--state DIR] [--entity E]             print fingerprints
webprint export    LOG... --out FILE.jsonl[.gz] [--entity E]     session aggregates (streamed)
webprint graph     LOG... --out FILE.cypher [--entity E] [--report FILE]
webprint catalogue [--out FILE.md]
webprint patterns  list [--json] [--patterns FILE]           the library (with overrides), MITRE, ids
webprint patterns  show (--state DIR | --report FILE) [--archetypes] [--emerging] [--campaigns]
                   [--campaign K0003] [--motifs] [--json]   archetypes / campaigns / kill chains
webprint patterns  explain --report FILE --session ID      every pattern's score for one session,
                                                           with because / against / missing
webprint patterns  refit --state DIR [--k 48]               refit archetypes, keeping ids (13.5)
webprint patterns  export --state DIR --out DIR             library, centroids, prototypes for the
                                                           browser app (13.12)
webprint allowlist check FILE... [--format csv|txt|json] [--config C] [--window-end T] [--json]
webprint allowlist export FILE... --to csv|txt|json [--out FILE] [--mode merge|replace]
webprint allowlist apply --report IN --allowlist FILE... --out OUT
webprint allowlist diff OLD NEW [--mode merge|replace] [--json]   the IP allow-list (section 29.7)
webprint bench     [--records 1000000] [--input LOG...] [--workers 1,2,4,8] [--json both|orjson|std]
                   [--micro] [--out DIR] [--keep] [--json-out FILE]          section 2.8
```

`detect` and `watch` take `--allowlist FILE` (repeatable) for the IP allow-list (section 29);
it is not `--allow-cidr` / `--allow-file` (`allow_cidrs`, never analysed), and each `--help`
names the other.

**Execution flags** (accepted by every command that reads logs or a state: `baseline`, `detect`,
`tune`, `show`, `export`, `graph`, `watch`, `bench`). They change speed and memory, never a
result, and are never saved (section 4.3):

```
--workers N              processes (default: all cores; 1 = in-process)
--partitions N           entity partitions (64)        --join-shards N   join shards (64)
--chunk-bytes N          input byte range per MAP task (64 MiB; suffixes K, M, G accepted)
--spill-dir DIR          spill directory (default: a private temp dir, removed afterwards)
--spill-compress         zlib level 1 on spill frames
--no-orjson              force the standard-library JSON parser (sets WEBPRINT_NO_ORJSON=1)
```

**Configuration flags** (accepted by `baseline`, `detect`, `show`, `export`, `graph`, `watch`;
on `detect`, flags override the state's config for this run only and are not saved unless
`--learn` saves the state):

```
--config FILE            JSON object of Config fields (synth writes sample_data/config.json)
--idle-gap S  --max-session S  --window S  --entity ip|ip+ua  --kinds LIST  --category LIST
--allow-cidr CIDR        (repeatable)          --allow-file FILE
--trusted-proxy CIDR     (repeatable)
--afd-backend CIDR       (repeatable)          --afd-backend-file FILE  (one CIDR per line,
                                                e.g. the AzureFrontDoor.Backend service tag)
--apim-vip CIDR          (repeatable)          --apim-behind-afd
--fronted-site NAME      (repeatable)
--sensitive-route REGEX  (repeatable)          --login-route REGEX (repeatable)
--known-scanner CIDR     (repeatable)          --threat-ips FILE
--mmdb-asn FILE  --mmdb-city FILE
--progress               progress lines on stderr
```

**Pattern flags** (accepted by `baseline`, `detect`, `show`, `watch`; they are configuration, so
the same precedence applies):

```
--patterns FILE          extra or overriding PatternDef JSON (section 13.4.1)
--pattern-layers LIST    library,motifs,archetypes,campaigns,extras ("none" turns all off)
--pattern-min-score X    --pattern-flag-score X     --no-flag-patterns  --no-flag-campaigns
--agent-ua STRING        (repeatable; adds to agent_uas)
--extra-category LIST    which extra sources to read (default all five; "none" = web only)
--killchain-window S     (10800)
--device-map FILE        lines "DeviceName site-or-host"
--site-identity SITE=ID  (repeatable; ID is oid:<guid> or app:<appid>)
```

Extra-source records are read from the same LOG arguments as web records (the category decides),
so `detect live/ x-live/` and `detect live.jsonl live_extras.jsonl` both work.

Order of precedence: defaults < state's config < `--config` < individual flags. List flags
extend the list rather than replace it. File flags read one entry per line; `#` starts a comment.

**Output.** `detect` prints entraprint's summary: counts of outliers, clusters, pattern and
campaign anomalies, then one block per anomaly — `[OUTLIER+CLUSTER] <display> [<entity>]
@<time>Z nn=<score> cluster=C1(<n> networks) pattern=<id> (<score>, <confidence>)
campaign=K0003(<days>d/<networks> nets) risk=<n>/10 <VERDICT>`, up to five signal lines, the
analyst summary, catalogue ids; suppressed anomalies are printed last under "Suppressed". Then
short sections for campaigns with a kill chain (one line per stage with its offset), emerging
archetypes, vanished archetypes and the top drift. Everything printed to the terminal (the
text report and `show`) goes through `terminal_safe`: control characters (ESC, BEL, C1, bidi
overrides) in attacker-written strings are shown as `\xNN` / `\uNNNN` escapes, so a request
path cannot drive the analyst's terminal. (Paths have control characters removed at parse time
as well.)

**Threat IPs (`ips`, section 30).** `webprint ips --report R` prints the top Threat IPs;
`--high-fidelity` keeps the addresses with two or more independent evidence families and adds
the reasons; `--format csv|txt|lookup|json` writes the exports; `--ip IP --ai-fidelity` prints
one address's AI-fidelity reason list. `detect` prints one "High-fidelity IPs" line after the top
threat IPs, `--hifi` embeds `report.hifi`, and `--ai-reaction-mode raise|strict|off` sets
`ai_reaction_mode`.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | success; for `detect`/`watch`: no unsuppressed anomaly at or above `--min-risk` (default 0) |
| 1 | runtime error: unreadable input, missing or corrupt state, no sessions to build a baseline from, `tune` with < 10 sessions, missing optional dependency |
| 2 | `detect`: at least one unsuppressed anomaly with `risk_score >= --min-risk`; `watch`: the same for any poll so far, on exit |
| 64 | usage error (`ArgumentParser.error` is overridden so argparse does not use 2) |
| 130 | interrupted (`consume`/`watch` stop cleanly on Ctrl-C and still checkpoint) |

`main(argv: list[str] | None = None) -> int`; `__main__.py` does `sys.exit(main())`.

---

## 20. Testing plan

pytest, numpy only, no network. Files under `tests/`; each builds its own small inputs
(`req(**overrides) -> WebRequest`, `hit(**overrides) -> WafHit`, hand-built `SessionAgg`s) and
imports only the real modules (no stand-ins: a module that does not import fails the suite). The
synthetic end-to-end run is a module-scoped fixture (generate → baseline → tune --apply → detect
--detail). Performance tests are of two kinds: **equivalence tests**, which always run and prove
that every fast path, cache, gate and parallel split gives the reference answer; and
**micro-benchmarks**, skipped unless `WEBPRINT_BENCH=1` (`pytest -s -k bench`).

The table lists the files that exist and what they check. Checks of the original plan that no
file implements yet are listed after it, so the table never claims coverage that is not there.

| File | What it checks |
|---|---|
| `test_parser.py` | the 4 records of `tests/fixtures/sample.json`: categories, ts (7-digit fractions), host without port, AFD `timeTaken`, status from strings, WAF verdict fields, APIM PascalCase with no IP, native APIM shape (the X-Forwarded-For chain kept, judged by `premark`), App Service ms; bare array, `{"records"}`, NDJSON, string `properties`, aliases, shield copies and trusted health probes dropped; **redaction** (no cookie, body, subscription key or query value in parsed items or `redact_record` output; WAF match values by shape); dedup; `TimeBucketDeduper`; fast `parse_time` equal to `datetime`; key-shape cache; early rejects; `wire`/`unwire` |
| `test_route.py` | placeholder rules, query keys, classification families, the combined gates equal the per-family regexes, redaction helpers; bench: `template`, `classify` |
| `test_waf.py` | `parse_rule_name`, action normalisation, detection-mode Block is not blocked, final action precedence, `redact_match_value` |
| `test_config.py` | networks, user-agent families and classes, categories, `Config` round trip |
| `test_jsonio.py` | `loads` with and without orjson, `iter_array` on a large array, `split_ranges` boundaries |
| `test_sessions.py` | correlate (joins 1-5, streaming `Correlator` equals `correlate()`), sessionize (entity rules, windows, `Sessionizer`/`StreamingSessionizer` equal `sessionize()`), aggregate (`SessionAcc` equals the list reference, round trip, `drop_benign_nets`/`NetGroupFilter`, `mark_distributed`/`distributed_marks` against brute force, `mark_waf_then_success`, `BlockIndex`), baseline profiles; bench: `SessionAcc.add` |
| `test_engine.py` | state save is atomic and keeps 3 versions, detect excludes its own session, cluster keys, star statistics, suppression, `learn`, `tune`, determinism; fingerprint signals, sparse store (search equals brute force, NumPy and pure paths), the parallel plan on aggregates, CLI exit codes |
| `test_parallel.py` | **raw-log parity**: a 10 000-record synthetic estate through baseline + detect with `workers` 1 and 3, `partitions`/`join_shards` 1 and 7, and a `chunk_bytes` that cuts files mid-way: report and state bytes identical; an NDJSON `PT1H.json` split by byte ranges gives the same report as read whole |
| `test_embed.py` | float32 rounding, normalisation, `.npy` I/O without numpy, `token_hash` vectors, `embed_one` equals `embed_csr` |
| `test_enrich.py` | enrichment off by default, threat matches, ASN/country through a fake mmdb reader |
| `test_eventhub.py` | `JsonlSink` hourly per-partition files, redaction, category filter, write-then-checkpoint in bulk, one fsync per file per checkpoint, the handle cap, replay de-duplication, housekeeping, partition assignment |
| `test_patterns.py` | the pattern library and matcher, motifs and sketches, archetypes, campaigns, the adaptive-automation signals, extra sources and the kill chain, the engine wiring; bench: `Matcher.match` |
| `test_triage.py` | `catalogue.py` (every signal kind has ids and rules), `analyst.py` (risk score equals the factors, verdict bands, the Claude path with a fake client), `graph.py` |
| `test_perf.py` | every optimised hot path against its slower reference on randomised inputs; bounded structures; benches (`WEBPRINT_BENCH=1`) |
| `test_progress.py` | progress lines, step timings, worker records |
| `test_synth.py` | same seed → identical files; both APIM shapes; duplicates; every planted entity present; `ScaleWriter` equals `Writer`; `generate_scale` identical for 1 and 3 workers |
| `test_end_to_end.py` | synth → `baseline` → `tune --apply` → `detect --detail` through the CLI once per module, then every `SCENARIOS` expectation (types on a flagged anomaly, signals, verdict range, patterns, campaign, kill chain, emerging, vanished); every `BENIGN` expectation; the named patterns of 18.4; the ARTEX chain's order, window and top match; the degraded web-only run; **no-false-positive allowlist** (no ordinary live session *likely malicious*, at most `max(3, 2%)` flagged). `python tests/test_end_to_end.py expected.json report.json` runs the same checks on any report (and refuses one made without `--detail`) |
| `test_regressions.py` | one test per defect fixed in the December 2026 review: fallback request ids (query digest kept through redaction), Log Analytics / AzureDiagnostics shapes, BOM, NDJSON `PT1H.json`, Entra Application object id vs appId, health-probe UA trust, APIM X-Forwarded-For trust, WAF-only status 0, log-only bot rows, verified good bots, double-encoded payloads, ASN nets and the typo rule, worker death, deep nesting, WAF match-value redaction, serialised `on_records`, consumer-process failure, housekeeping, command-line redaction, `{jwt}`/`{token}`, watch replay, orphan state versions, control characters, the Claude score floor, and the test-suite checks themselves |
| `test_ir.py` | the Splunk IR (owned by the Splunk app; see splunk/DESIGN.md) |

**Planned, not implemented as separate files.** `test_correlate.py`, `test_sessionize.py` and
`test_aggregate.py` are covered by `test_sessions.py`; `test_fingerprint.py`, `test_store.py`
and `test_cli.py` by `test_engine.py`; `test_analyst.py` and `test_catalogue.py` by
`test_triage.py`; `test_motifs.py`, `test_archetypes.py`, `test_campaigns.py`, `test_extras.py`
and `test_sketch.py` by `test_patterns.py`. Not covered anywhere yet: `test_bench.py` (the
`webprint bench` command end to end), the per-signal table test
(`test_every_signal_has_a_test`), the per-pattern positive/near-miss table
(`test_every_pattern_has_a_test`), report parity with and without orjson (only `loads` is
compared, in `test_jsonio.py`), and clean-up of the spill directory after a worker exception.
Spill runs and merges are covered by `test_engine.py` (`test_spill_runs_and_merges_equal_sorting`)
and `test_perf.py` (tiny `spill_records` and frames give the default aggregates).

Reaction to failures and High fidelity (section 30): `tests/test_react.py` (26 hand-built
streams from `webprint.rvectors`, among them the planner, fixed and jittered sleeps, backoff,
fuzzer replay, re-encoding only, pre-redacted input with and without a WAF rule shift, parameter
mining, a non-superset follow, only 401s, `multi_client`, an `origin:` session and a WAF false
positive on a name; character-class shapes where wording never survives; the bounded `RAcc`;
the packed form; texts without values; the ladder raising low to medium only, never above, with
mode `off` changing nothing; scores, verdicts and campaigns unchanged; the prompt withholding the
details), `tests/test_hifi.py` (the families, the block-list exclusions of R17, safe cells,
template reasons, the shared intel rules, the AI-fidelity reason lists, the CLI),
`test_end_to_end.py` (the synth expectations) and the parity vectors
`generated/react_vectors.json` and `hifi_vectors.json`.

---

## 21. Known gaps

*0.1.7 (section 31):* SMB share names are not read (no source carries them; the KQL export
hunts them); ACR image-push comments are not read; Application Gateway logs whole seconds, so
pause timing and concurrency are unavailable on AGW-only sessions; Application Gateway behind
Front Door without Front Door logs has no attacker address (every row is `origin:`; the
heuristic Front Door -> AGW join did not ship); header sets exist only where API Management logs
header names, and header-set novelty against a baseline is not implemented; the generic odd
prefix sees DNS names only through named hits; the pre-redaction features (`qpol`, `pstat`,
`marks`, `hset`) are not written to Event Hub sink records, so files written by `consume` /
`watch` give `missing: pre_redacted` for them (raw diagnostic files, Log Analytics exports and the
Splunk IR have them).

* **No ASN or geography in any of the four categories.** Without the `[geo]` extra and mmdb
  files, `net:` sessions group by /24, `novel_network` uses /24s, and `novel_country` never
  fires. A spray from residential proxies spread over hundreds of /24s (scenario 4) is caught by
  `mark_distributed`, but as one finding per /24 rather than a handful per provider.
* **Client identity is missing or untrustworthy in places.** APIM exports without
  `CallerIpAddress` (the user's sample) can only be attributed to a key, a user, or the service
  as a whole. App Service behind Front Door sees only Front Door's egress, so its requests are
  profiled per site (`origin:`), not per client; the exact client is known only through the AFD
  record, and the AFD ↔ App Service join is heuristic. Exact AFD ↔ APIM joins need
  `X-Azure-Ref` and `X-Forwarded-For` in APIM's "headers to log".
* **Bodies are not kept.** Injection in POST bodies, GraphQL abuse and cookie replay are only
  visible through the WAF's match variables or their effects (5xx, sizes).
* **Batch effects.** Sessions are cut at file boundaries; clusters and distributed marks only see
  sessions in the same run (or, for `watch`, the same poll). Live sessions are not added to the
  history during a batch, so an attacker's second session in one batch is as novel as the first.
* **Late and duplicate delivery.** Batch de-duplication is exact. Streaming de-duplication
  remembers `dedup_horizon` of record time, and an overflowing bucket lets duplicates through
  (counted); WAF rows later than `join_ttl` become separate WAF-only requests; streaming sessions
  closed early (late data, `max_open_sessions`) split.
* **Benign automation looks like attacks.** Monitors, partner crons, SPA polling, mobile
  background sync and CDN prefetch rely on profiles and allow-lists. Expect a few weeks of tuning
  per estate (allow-lists, `fronted_sites`, `known_scanners`).
* **Clustering.** Single linkage can chain; the signal requirement and `cluster_max_nn` stop
  thousands of identical benign sessions from forming clusters, at the cost of missing a botnet
  whose sessions carry only severity-1 signals.
* **Unverified schema details** (from `schemas.md`): `sslJA4` key casing, `clientCountry`,
  the exact DRS 2.x blocking rule id, `details.data` format, App Service `Result` values,
  `HttpLogs` alias, `Referer`/`Referrer` spelling. The parser reads keys case-insensitively and
  treats every field as optional; check against live records before relying on them.
* **Scale limits** (section 2). Webprint scales on one machine: processes, not a cluster. Past
  what one machine's cores and disk can parse (roughly a billion records a day at the targets of
  section 2.9 on 32 cores), pre-aggregate upstream: an ADX/Stream Analytics `summarize` that
  emits `SessionAgg` JSONL, which `detect` reads directly. Skew: one partition holds a whole
  `origin:` site, a busy shared API key, or (with ASN enrichment) a large ISP's addresses, so the
  slowest partition bounds the REDUCE stage; partitions are scheduled largest first to soften
  this. `.gz` and `.json` inputs cannot be split, so a single huge compressed file is parsed by
  one worker; keep hourly files. Search is exact; its cost grows with live x baseline posting
  lengths, so an estate whose sessions are all different (no duplicate collapse) and whose
  tokens are hot needs a lower `stop_df` or a smaller baseline window.
* **Approximations made for scale.** Patches from the heuristic App Service joins reach the
  primary view only, not its copies. `fronted()` in a baseline uses the whole baseline's counts,
  not an as-of count. Popularity keys beyond `popularity_keys` are approximated by a count-min
  sketch, which can only suppress `rare_*` signals. `SessionAcc` caps (`edge_cap`, 64 values
  per counter, 4 096 ids per edge) cut evidence on very large sessions, never the counts.
* **Pattern identification is evidence, not proof.** The library is hand-written and will need
  tuning per estate (`--patterns`); a match says the behaviour has the *shape* of the pattern.
  `token_replay` is inferred from APIM identity and network changes only (tokens and cookies are
  never kept) and is capped at medium confidence. Web logs carry no user names, so
  `password_spray` and `credential_stuffing` are told apart by shape only, unless Entra sign-ins
  are connected.
* **Archetypes** depend on `archetype_k` and on a baseline of several days; with fewer than
  `vanished_min_days` baseline days nothing can vanish, and with a one-day baseline almost
  everything new looks emerging. Assignments of a long-lived state drift as the estate changes
  until `patterns refit`. Emerging groups found in one run are only as wide as that run.
* **Campaign linking** is single linkage over band keys: a very common kit (one scanner used by
  many unrelated actors) can link unrelated actors into one campaign by tooling. Pattern equality
  in every key and the common-motif stop set limit this; the campaign's networks and days show
  when it happened.
* **Kill chain coverage** depends on the extra sources, their licences and their joins. Defender
  XDR process events exist for servers with Defender for Endpoint (an IIS VM), not for App
  Service workers; Graph activity logs and some sign-in categories need Entra ID licences that
  not every tenant has; Key Vault and Entra joins to a web campaign need the attacker to reuse
  an IP, or `site_identities` / `device_map` to be configured, or an identity carried by an
  earlier joined event. When a source is absent the report says so (`missing_sources`) instead
  of implying the stage did not happen. Process command lines are not kept, so the evidence is
  the classified verbs.
* **ASP.NET / IIS exploitation** is detected through generic indicators and effects only. No
  vulnerability-specific signature is shipped (the intel names "NemesIIS"; nothing about it is
  verifiable here), and ViewState payloads in POST bodies are visible only through WAF match
  variables and the 500s they cause.
* **Adaptive-automation campaigns link per target.** Two runs of one framework link into one
  campaign only on the same site (13.7), so one operator moving to another site starts a new
  campaign (the shared TLS stack and motif are still visible in both signatures), and two
  operators on the same site at once would share one. Kill chains follow the campaign.
* **Shared keys and origin sessions defer to the client.** Per-client signals on a shared key
  and on an `origin:app` site session are left to the clients' `ip:` sessions (10.2, 7.1). When
  the join that puts the request in the client's session is wrong (the heuristic App Service
  join picks the wrong neighbour), the evidence lands on the wrong client, never on none.
* **Machine-speed tempo thresholds** (100 routes in 5 minutes, sub-second think time) separate
  fast automation from people and ordinary crawlers on the synthetic estate; slower, deliberately
  paced automation
  falls back to the mutation, stage and campaign evidence, and below that to OUTLIER alone.
* **The Claude analyst** sends fingerprints (IPs, hosts, routes, UA strings) to Anthropic when
  enabled. It is off by default.

* **Reaction to failures is approximated** (section 30). No response body is logged, so "tried
  the parameter the 400 named" is a parameter-name superset change after a request-shape error.
  Rephrasing rests on a character-class shape: two different payloads with the same shape count
  as one, and a one-character punctuation change counts as a rephrase (the WAF rule shift is a
  second, payload-free basis). An agent that pauses the same after every response is missed by
  design; a person with a playbook can fall inside the 1–10 s band (the Burp-Repeater
  look-alike of the demo does, with no AI tier). Whether `time` is a request's start or end is
  [unverified]. The floors are not tuned.
* **High-fidelity independence is by data path.** A threat-intelligence feed that re-ingests
  CISA advisories is counted once (one `listed` family); other shared upstream sources are not
  detected.

---

## 22. Phase 2: the Splunk app (not built now)

The same decision as entraprint, for the same reasons: **one engine, run server-side**, with
fortiprint's browser UI as a thin client.

* Splunk custom commands (`splunklib`, protocol v2, reduce-phase `_Collecting` accumulator):
  `webprintbaseline`, `webprintdetect` (`recent=3600 min_risk=3` for the hourly saved search),
  `webprintcollect` (per-user parsed records) and `webprintstate action=...` (stats, sessions,
  neighbours, tune, thresholds, build/detect from collected records), over
  `sourcetype=mscs:azure:eventhub` from the Splunk Add-on for Microsoft Cloud Services.
  Commands stream records straight into the sessionizer and keep only aggregates, which fixes
  entraprint's ~9 KB per record retention.
* The pure-Python paths in `vectors.py`/`store.py` already make the engine NumPy-free for
  Splunk's Python, for small stores; large stores need NumPy (memory-mapped segments, section
  2.5). Custom commands run the plan of section 2.3 with `workers=1` (Splunk already
  parallelises across indexers), feeding `SessionAcc`s directly.
* The page reuses fortiprint's Preact/ECharts/sigma/UMAP components through entraprint's
  SPL-backed `engine.js` shim, with web signal labels and the graph node types of section 17.1,
  fed by `detect(detail=True)`'s `results`.
* Carry over: one shared baseline-name regex, the `CURRENT` pointer for atomic state, a recency
  filter on every distributed-detection branch, admin gating of threshold changes, the
  `WEBPRINT_PROGRESS` stderr protocol for the page, `[kv] maxchars` above 10 KB (WAF and APIM
  records are large), reproducible packaging with AppInspect.
* Not carried over: fortiprint's in-browser engine and IndexedDB store, except perhaps as an
  offline workbench that loads `export` files.
* **Patterns view** (section 13.12). Data it needs, all from the report and `patterns export`:
  per-anomaly `matched_patterns` with `because`/`against`/`missing`; every `results` row's
  `archetype`, `campaign`, `motifs`, `timing` and `pattern_view`; `archetypes[]` with labels,
  exemplars and the per-day `days` series; `emerging[]`, `vanished[]`, `drift`; `motifs.shared`
  and `motifs.novel`; `campaigns[]` with `days`, sample entities and networks, `success`, and
  `kill_chain.events` on a shared time axis; `sources` for the "not connected" badges; the library
  JSON, centroids and prototypes for the JS parity tests (the JS engine must reproduce library
  matches, archetype assignment and prototype scores on the same vectors).

---

## 23. Size budget and build order

The engine should land between 9,000 and 12,500 lines (without tests); section 2 adds about
2,000 lines to the first estimate, mostly in `parallel`, `store`, `aggregate` and `bench`, and
section 13 about 3,700 (with the synthetic scenarios):

| Module | Lines | Module | Lines |
|---|---|---|---|
| config | 350 | baseline | 400 |
| jsonio | 150 | fingerprint | 800 |
| route | 250 | vectors + embed | 300 |
| waf | 150 | store | 650 |
| parser | 550 | parallel | 700 |
| correlate | 350 | engine | 550 |
| enrich | 100 | analyst | 350 |
| sessionize | 300 | catalogue | 250 |
| aggregate | 750 | graph + progress | 250 |
| eventhub | 300 | synth (+ scale) | 1,650 |
| bench | 300 | cli | 500 |
| sketch | 300 | motifs | 450 |
| patterns (library ~350) | 800 | archetypes | 450 |
| campaigns (+ kill chain, state) | 700 | extras | 450 |
| | | **total** | **~12,050** |

Build order for parallel work (each step needs only the interfaces above, not the code):

1. `jsonio`, `config` (with the section 4.1 pattern constants), `route` (the `aspnet:` flags and
   families), `waf`, `vectors`/`embed`/`store`, `sketch`, `progress`, `catalogue`, `synth` (both
   writers, extra-source writers, scenarios 12-16).
2. `parser`, `extras`, `correlate`, `enrich`, `sessionize`, `motifs`, `aggregate`
   (accumulators first, with the list-based references beside them for the equivalence tests).
3. `baseline`, `fingerprint` (the five new signals), `patterns`, `graph`.
4. `parallel` (MAP/JOIN/REDUCE/FPRINT with `workers=1` first, then the pool and the parity
   test), `archetypes`, `campaigns`, `engine`, `analyst`, `eventhub`, `cli`; then the end-to-end scenario tests, `tune` on
   the synthetic estate, and the README's expected output.
5. `bench`, `synth --scale`; run the benchmark on the build machine and write
   `docs/PERFORMANCE.md` (section 2.9): every target with its measured value, met or missed,
   the machine, Python/numpy/orjson versions and the command lines. Profile (`cProfile`,
   `py-spy` if available) any stage that misses its target and record what was tried.

---

## 24. Targeted runs: one IP or range (`target.py`)

A **targeted** detect analyses only the sessions of one or more client addresses or ranges
against an existing baseline. It is the Python half of `splunk/DESIGN.md` section 22, which has
the SPL, the browser and the evidence. The two engines give byte-identical reports for the same
rows and target (`splunk/DESIGN.md` section 5).

### 24.1 The target

`webprint/target.py` (new) holds the grammar, the `Target` class and the constants. The grammar
of `parse_targets` is in `splunk/DESIGN.md` 22.2:

* strict IPv4 dotted quads, or IPv6 without an embedded quad or zone;
* an optional `/prefix`, with the host bits cleared;
* a target needs at least `/16` (v4) or `/48` (v6);
* at most 16 CIDRs;
* error codes `empty`, `too_long`, `chars`, `address`, `prefix`, `too_broad`, `too_many`,
  `mapped` (an IPv4-mapped IPv6 address, in hex or dotted form: give the IPv4 address).

`Target.cidrs` are the normalised `str(ip_network)` texts, sorted by (version, network, prefix).
`Target.query` holds the items as given.

```python
Target.parse(items, window=None) -> Target            # TargetError(.errors) on any error
Target.keep(view) -> bool          # ip: view whose address is in a CIDR; net: view whose network
                                   # lies inside one CIDR; key:/user:/origin: never
Target.keep_entity(entity) -> bool # the same on an entity string (aggregate files)
Target.claims(r) -> bool           # not kept, but contains(r.client_ip) or (B_XFF and contains(r.xff))
Target.report(stats, lives) -> dict
```

### 24.2 Where the filter runs

The filter runs where a joined request's views are emitted to their partitions
(`parallel._emit_views`). Joins, join facts and patches still see every request and every view.
The views keep their unfiltered primary flag and peers.

A request counts as the target's when one of its `ip:` views is kept. The `ip:` entity is the
client address after the trust rules of sections 6.1 and 7.1:

* Front Door: the socket IP, unless a trusted proxy;
* APIM: the trusted right-most X-Forwarded-For hop;
* App Service: the direct `CIp` only.

So a forged header neither pulls another client's requests in nor pushes the target's out.
`parse_stats` gains `target_requests`, `target_other_requests` and `target_claimed_requests`,
but only in targeted runs.

The target is plumbed through the plan:

* `Plan.target`;
* `run_plan(..., target=None)`;
* `aggs_from_paths(..., target=None)` and `aggs_from_records(..., target=None)`, which set
  `AggRun.target`;
* aggregate files are filtered with `keep_entity`.

A target with `purpose="baseline"` is a `ValueError`. `LivePipeline` (`watch`) takes no target.

### 24.3 Detect in targeted mode

`detect` reads `run.target` (or the `target=` keyword for an iterable of aggregates). With a
target:

* `learn=True` raises `ValueError("a targeted run never learns")`.
* `pattern_readonly` is forced, so the pattern state is deep-copied and never saved.
* CLUSTER is skipped (`clusters: []`).
* `PatternRun.populations` and `PatternRun.emerging` are skipped (`archetypes: []`,
  `emerging: []`, `vanished: []`, `drift: {"jsd": 0.0, "top": []}`), and an anomaly's
  `archetype` has no `status`.
* Motifs and campaigns run over the targeted sessions, linked against the baseline state's
  campaigns.
* `report["target"]` is set (`splunk/DESIGN.md` 22.6) with these keys:
  * `version`, `query`, `cidrs`, `window`;
  * `requests`, `other_requests`, `claimed_requests`, `sessions`, `nets`;
  * `not_evaluated = ["cluster", "emerging", "vanished", "drift", "archetype_status", "learn"]`;
  * `partial = ["campaign", "motifs", "batch_popularity", "related", "waf_then_success",
    "distributed", "origin_join"]`;
  * `baseline = "used"` and `without_baseline = []` (below).

**Without a baseline** (`detect(..., target=T, baseline=False)`, `splunk/DESIGN.md` 22.12): the
state must be `State.cold(cfg)` (empty profiles and store, no pattern state, version 0) and
`learn` False, else `ValueError`. Nothing is compared with past behaviour: no OUTLIER, `nn_score`
and `thresholds.outlier` are `None`, `fingerprint_agg(cold=True)` skips the novelty pass,
`ipstats.build(compared=False)` leaves every seen-before field `None`, campaign `new` and motif
novelty are `None` (`PatternCtx.for_detect(cold=True)`), `detail` is forced on, and
`report.target` has `baseline = "none"` and `without_baseline = WITHOUT_BASELINE`. Only PATTERN
and CAMPAIGN flag sessions, so a cold run may flag nothing. The window-only evidence (patterns,
campaigns and kill chains from the run's own episodes, CISA, classification, assets) is
computed as in any targeted run.

The per-session results are those of a full run of the same rows:

* OUTLIER, PATTERN and signals;
* fingerprints and neighbours;
* the kill chains of the campaigns the target's sessions join.

The tests compare them on six attacker IPs of the synthetic estate.

### 24.4 Command line and IR entry points

```
webprint detect LOG... --state DIR --target-ip 203.0.113.150 [--target-ip 198.51.100.0/24 ...]
webprint detect LOG... --config C --target-ip 203.0.113.150 --no-baseline
python -m webprint.ir run ... --live-window a,b --target-ip IP|CIDR [--target-ip ...]
python -m webprint.ir run --no-baseline --live L... --config C --target-ip IP|CIDR
python -m webprint.ir fetch ... --target-ip IP|CIDR [--target-ip ...]
```

* `--target-ip` can be repeated, and each value may hold several items separated by commas.
* An invalid target, or `--learn` together with `--target-ip`, prints a message for each bad
  item and exits. `webprint detect` exits with `EXIT_USAGE` (64), like its other usage errors,
  because its code 2 already means "anomalies found". `python -m webprint.ir run|fetch` exit
  with 2.
* `detect --target-ip` never saves the state, even when the patterns changed.
* `ir.run(..., target=None)` applies the target to the live input only; the baseline is built
  from the full baseline IR unless `use_baseline=False`. The window is `live_window`.
* `detect --no-baseline` needs `--target-ip` and never reads a state (`--state` is then an
  error, and it is required otherwise); the config comes from `--config` and the flags. It never
  creates or saves a state, and always writes the per-session results. `ir.run(use_baseline=
  False)` needs a target and no baseline input; it builds, tunes and saves nothing and returns
  `"tune": None` (the `"ir"` baseline counters are `{}`). `ir run --no-baseline` needs
  `--target-ip` and refuses `--baseline`, `--baseline-window`, `--no-tune`, `--tune-out`,
  `--state` and `--learn`; `--baseline` is required otherwise. Usage errors exit with
  `EXIT_USAGE` (detect) or 2 (`ir run`).
* `ir.fetch(..., target=None)` pulls the web slices with `ir.target_web_search(cidrs)` and the
  extras unfiltered. It writes `"target": cidrs` in each `#wp` meta line.
* `ir.target_row_keep(row, cidrs)` is the Python reference of the SPL superset filter: an IR web
  row whose Front Door/WAF client or socket IP, APIM caller IP or any X-Forwarded-For hop, or App
  Service `CIp`, is in a CIDR. Extra-source and `~drop` rows are always kept.
* `webprint show/export/graph --entity E` are unchanged.

### 24.5 As built (2026-12-18)

Details the contract left open, which `target.js` must match (the vectors check them):

* **Whitespace.** `split_items` splits on `[ \t\n\r\f\v,]+` (ASCII whitespace only, not
  `\s`), and items are trimmed of the same six characters. Python and JS disagree on what
  Unicode whitespace is, so any other space character is a `chars` error.
* **Length.** `too_long` counts code points (Python `len`; JS `[...item].length`). It is
  checked before `chars`.
* **Empty items.** Empty items (after the trim) are skipped and are not in `query`. When no item
  is left, the only error is `{"item": "", "code": "empty"}`.
* **Query and errors.** `query` keeps every non-empty item, invalid ones and duplicates
  included. `too_many` is reported once, on the 17th distinct valid CIDR; later items are
  checked but not added. The prefix is checked before the address (`1.2.3.999/40` is `prefix`).
* **Nets.** `covers_net(key)` parses the key with the same grammar and a minimum prefix of 0.
  A key without `/` (ASN keys) is `False`. `report.target.nets` holds distinct entities, sorted.
* **Claims.** `claims(r)` is counted only for a request none of whose views was kept.
* **Iterable form.** `detect(aggs, state, target=T)` keeps only the aggregates `keep_entity`
  accepts, like aggregate files.
* **Terms.** `target_terms` always wraps its terms in parentheses, even when there is one term:
  `(TERM(203.0.113.150*))`.
* **`target_row_keep`.** It reads the X-Forwarded-For hops of the APIM headers cell with the
  regex of `webprint_target_ips` (ASCII, case-insensitive), not a JSON parser, so it matches
  the SPL. Values are trimmed of spaces and tabs (`trim`), and `[v6]...` and `a.b.c.d:port`
  are cut as in the macro.
* **Vectors.** `vectors.json` `target` has `split`, `parse`, `parse_search` (with
  `SEARCH_MIN_PREFIX`), `spl` and `keep_row`.
* **Demo.** `manifest.target_report` also has `window` (the live IR's whole UTC days,
  `[1797206400, 1797292800]` for the demo). `manifest.target_report_cold` is the same target
  without a baseline (`report.target_cold.py.json.gz`). The demo page passes it as `liveWindow`, because
  `ir.run` applies `live_window` to the live rows as well as recording it.

**Batch popularity changes per-session results a little.** The live batch's route and
user-agent popularity (`batch_popularity`, partial) counts only the target's sessions. So a
client family or route that other live clients share can read as rare. On the 4-day synthetic
estate, 198.51.100.160 and the stuffing cluster member gain a `rare_ua` signal ("Rare client
software: headlesschrome"), and the nn score moves by up to 0.002 (0.548536 → 0.54654). The
features, stages, patterns, verdicts and kill chains stay equal. `tests/test_target.py`
compares the signals without `rare_ua`/`rare_route` and the nn scores within 0.01. On the docker
e2e IR, the six attackers were exactly equal.

**Measured** on the docker e2e IR (live day 2026-12-14, baseline state built once, workers 1;
`detect` includes MAP/JOIN/REDUCE):

| Input | Rows | Detect | Speed-up |
|---|---|---|---|
| Full live IR, untargeted | 56 185 | 5.82 s | 1× |
| Full live IR, `--target-ip 203.0.113.150` (engine filter only) | 56 185 | 3.3–3.7 s | 1.6–1.8× |
| `target_row_keep` rows (the targeted SPL), 203.0.113.150 | 3 253 | 0.29 s | 20× |
| the same, 198.51.100.160 / 198.51.100.23 / 203.0.113.88 | 2 850 / 2 375 / 2 697 | 0.41 / 0.20 / 0.31 s | 14× / 29× / 19× |
| the same, 192.0.2.150 / 91.200.15.27 | 1 522 / 1 589 | 0.07 / 0.09 s | 85× / 67× |
| the same, 203.0.113.0/24 | 4 648 | 0.66 s | 9× |

Most of the gain comes from fetching fewer rows. On the full IR, parsing and the joins still
read every row.

---

## 25. Threat IPs: per-IP metrics (`ipstats.py`)

`report.ips` holds per-IP metrics, window totals, per-bucket series, a compare block, and the
`other` remainder for the rows it does not list. It is computed only from the run's own records,
plus the baseline state for "seen before". It is the Python half of `splunk/DESIGN.md`
section 23. That section has the decisions (I1-I8), the JSON shape (23.2), every formula
(23.4, 23.5), targeted mode (23.7), edge cases (23.8), the prototype evidence (23.9), the UI
(23.10) and the tests (23.11). Both engines must give byte-identical `ips` blocks (section 5 of
`splunk/DESIGN.md`).

### 25.1 Module

```python
# webprint/ipstats.py (new)
IPS_VERSION = 1
IPS_TOP = 500                 # non-anomalous IPs kept, by requests
IPS_ANOMALOUS_MAX = 2000      # anomalous IPs kept, by (max severity, anomalies, requests)
LIST_CAP = 16                 # names per list in a row
HOSTS_COUNT_CAP = 256         # assets.n_hosts counts distinct Host values up to this
THIN_HOURS_CAP = 64           # hours per thin tally ([hour, requests] pairs, the smallest)
THIN_DAYS_CAP = 400           # UTC days per thin tally ([day, requests] pairs, the smallest)
SIGNIN_IPS_MAX = 200_000
DUR_EDGES = (60, 600, 3600, 14400, 86400)
REQ_EDGES = (10, 100, 1000, 10000)
SPRAY_MIN_PATHS, SPRAY_MIN_PPM, SPRAY_MIN_HOSTS = 50, 10.0, 3

def address_of(entity: str) -> str            # "ip:a|ua" -> "a"
def window_unit(window: tuple[float, float] | None) -> tuple[str, float, int]  # (unit, t0, buckets)
def known_nets(profiles: ProfileStore, cfg: Config) -> frozenset[str]   # built per detect run
def site_name(host: str) -> str               # "x.azurewebsites.net" -> "x" (assets.app_sites)

class IpAcc:
    """One address's partial (__slots__): the sums, sets and stream state of 23.4 that come from
    aggregates. No per-request data."""
    def add(self, a: SessionAgg, att: tuple | None, known: bool) -> None   # in (start, entity) order
    def add_thin(self, t: list) -> None
    def to_tuple(self) -> tuple                     # marshal-able; from_tuple(t) -> IpAcc

class IpPart:
    """The fold of one detect partition."""
    def __init__(self, cfg: Config, window, unit_info) -> None
    def add(self, a: SessionAgg, att, known: bool) -> None
    def close(self, thin: dict[str, list] | None, signins: dict[str, tuple[int, int]] | None,
              nets: frozenset[str], spill: Path) -> dict
        """Write every IpAcc (address order) to `spill`; return the partition's population sums:
        counts, baseline classes, series ips/new/requests, compare sides, histograms,
        aggressiveness, attribution, direct_to_origin, sign-in matches, geo counters."""

def build(lives, types, prun, parts: list[dict], spills: list[Path], window, state, run,
          report: dict, targeted: bool) -> dict
    """Parent: rank anomalous addresses from lives, stream the spills once (anomalous partials +
    the IPS_TOP heap), build the rows (partials + lives + prun), sum the population totals,
    `other`, series, compare and histograms. Verdict-dependent fields are None."""

def finish(report: dict) -> None
    """End of analyse_all: verdict, max_risk and the stages union per row; the verdict totals,
    series.malicious, compare.*.malicious, attack_types, assets, the mitre names and
    geo.likely_malicious; the final row sort. Idempotent: running it twice gives the same
    block."""
```

### 25.2 Plumbing (what changes where)

* **`aggregate.py`.** `SessionAgg` gains `first_block: float = 0.0`, `ok_after_block: int = 0`
  and `forwarded: int = 0`, after `origins`. `SessionAcc` gains the slots `fb`, `oab`, `fwd`,
  `addr` and `nblk`. In `add()`, after the WAF block:
  * `if blocked and (fb == 0.0 or ts < fb): fb = ts; nblk += 1` (nblk counts every blocked
    request);
  * `if ok and fb and ts >= fb: oab += 1`;
  * for `ip:` views, `if addr != (r.socket_ip if r.category in ("afd", "waf") else r.client_ip):
    fwd += 1`. `addr` is set from `view.entity` when the accumulator is created.

  `SCHEMA_VERSION` stays 1 (23.3).
* **`sessionize.py`.** `Sessionizer(..., on_drop=None)` and `StreamingSessionizer` call
  `on_drop(acc)` for each `ip:` session dropped under `min_events_ip`.
* **`parallel.py`.**
  * The REDUCE task with `purpose="detect"` folds the dropped accumulators into `ThinIp` lists
    and writes `thin{p:05d}.run` (sorted by address).
  * `ReduceOut.thin`, `PlanResult.thin` and `AggRun.thin` are aligned with `parts`.
  * `reduce_extras` passes a `signins` dict to `extras.reduce_events`, merges the partitions,
    applies `SIGNIN_IPS_MAX` and sets `AggRun.signins`.
  * A target filters the thin tallies with `Target.keep_entity("ip:" + addr)`.
* **`extras.py`.** `reduce_events(events, cfg, stats, *, presorted=False, signins=None)` adds
  each closed `aad_signin` episode's `fail` and `ok` to `signins[ip]`.
* **`campaigns.py`.** The event dicts of `join_episodes` gain `"device"`; the report is
  unchanged.
* **`patternrun.py`.** `PatternRun.devices_of: dict[str, list[str]]` is filled in
  `campaigns()`.
* **`engine.py`.**
  * `_CTX` gains `ips`: the `IpPart` factory, `window`, `thin` per partition, `signins` and
    `nets`.
  * `_detect_part` calls `part.add(a, pat[1], profiles.get(a.entity) is not None)` for each
    `ip:` session in `flush()`, once the patterns of the block are known. At the end it calls
    `part.close(...)` to the spill `work/ips{part:05d}.run`. It returns `(out, sums)`
    instead of `out`; `_detect` unpacks the pair before `heapq.merge`.
  * `_detect` collects the sums. After `prun.finish(report, anomalies)` (so `report.sources`
    is final), it sets `report["ips"] = ipstats.build(...)`.
  * The iterable form of `detect` (no `AggRun`) has no thin tallies or sign-ins.
* **`analyst.py`.** `analyse_all` ends with `ipstats.finish(report)` when `"ips" in report`.
* **`target.py`.** `PARTIAL` gains `"ips_population"` (appended).
* **`ir.py`.** `vectors()["ipstats"]` uses the format of `splunk/DESIGN.md` 23.12.
  `ir.run`, `ir demo` and the e2e reports pick up `ips` with no further change, because they
  call `detect` and `analyse_all`.
* **`cli.py`.** No new flags. `webprint show --report` may print a short "Threat IPs"
  summary: the top 10 rows and the totals line.

### 25.3 Cost

The extra memory is bounded:

* O(IPs in a partition) inside each FPRINT worker;
* O(`IPS_ANOMALOUS_MAX` + `IPS_TOP`) partials, plus the bucket arrays, in the parent;
* the sign-in tally (at most `SIGNIN_IPS_MAX` IPs);
* the `known_nets` set of the run (one entry per distinct /24 or /64 of the baseline's `ip:`
  profiles), built in each detect run: `LivePipeline` learns and evicts profiles between polls,
  so a set cached on the store went stale when a learn and an evict kept its size.

Requests are never kept. The extra time is one fold per `ip:` session, one sequential read of
the per-IP spills (about 300 bytes an IP) and `finish` over the rows. The target is under 5% of
detect. The builder measures it with `webprint bench` at 1M records and records the result in
25.4 as built.

### 25.4 As built

Deviations from 25.1-25.3 (the contract of `splunk/DESIGN.md` 23 is unchanged unless said):

* **No population sums from the workers.** `IpPart(window, geo)`, `IpPart.add(a, att, known,
  maxsev)` and `IpPart.close(spill, compress) -> int` only write one partial per address (in
  address order) to `work/ips{part:05d}.run`; `_detect_part` returns `out` as before. `build`
  streams every spill and every thin file once, merged by address (`heapq.merge`), and sums the
  population totals, series, compare sides, histograms, baseline classes, aggressiveness,
  attribution, geo and resource tables itself, keeping only the anomalous partials and the
  `IPS_TOP` heap. One pass, no second read; the parent holds O(kept rows + buckets + resources).
* **Signatures.** `build(*, lives, types, prun, spills, thins, signins, window, state, report,
  stats, targeted, defs)`; `IpAcc.add(a, att, known, maxsev, u, b0, nb, geo)`; `finish(report)`
  as specified. `signins_from_episodes(episodes)` gives the tally for the iterable form of
  `detect` (no `AggRun`: `watch`), which has no thin tallies.
* **Thin tallies** are written by each REDUCE partition to `aggs/t{p:05d}.run`
  (`ReduceOut.thin_ips`); `PlanResult.thin_ips` and `AggRun.thin_ips` are the list of those
  files (not aligned with `parts`), `AggRun.signins` the merged sign-in tally. A targeted run
  needs no filter: the MAP stage already emits only the target's views.
* **`_is_agg_file`** reads the whole first line (up to 1 MB) instead of 4 KB: an aggregate file
  whose header holds a large config was misread as a log file.
* **`max_severity`** per row (the fingerprint's maximum over the address's sessions) ranks the
  anomalous addresses for the 2000 cap, as 23.1 I4 says; it is also reported.
* **Vectors.** `ir.ipstats_cases()` are hand-built `SessionAgg`s run through `IpPart`, `build`
  and `finish` by `ipstats.run_case` (no engine); `vectors.json` `"ipstats"` holds
  `[case, {partials, ips, finished}]`, `"resource_ids"` the resource-id cases of 25.5.
* **Text report.** `detect` and `watch` print "Top threat IPs": the totals line and the 10
  riskiest anomalous rows (risk, verdict, requests, days, attack with its ATT&CK id, baseline,
  spray/focused, direct to origin, full chain, time to detect and to block, campaigns), after
  one "Azure resources targeted" line (the top 5 of `totals.resources`, names with control
  characters replaced).

Cost (`webprint bench --input` on the same 1M-record scale estate, 2 days, before = HEAD
`fe12d79`, after = this change, both run back to back on the 4-core build machine):

| measure (1M records: 502 651 baseline, 547 974 live; 21 608 client IPs, 2 301 with a session of 3+ requests, 1 143 rows kept) | before | after | change |
|---|---|---|---|
| `bench` detect s, workers 1 / 4 | 75.98 / 24.16 | 81.72 / 27.80 | +7.6% / +15% (run-to-run noise on this machine is about +-5 s: a separate detect-only run below gave +2.9%) |
| `bench` baseline s, workers 1 / 4 | 61.67 / 20.58 | 63.82 / 22.93 | noise (the baseline does no Threat IPs work beyond the per-request counters) |
| `bench` peak RSS parent MB, workers 1 / 4 (largest child) | 603 / 528 (316) | 655 / 538 (316) | +52 / +10 |
| detect only (fresh process, saved state, workers 1): s, peak RSS MB | 67.8 s, 421 | 69.8 s, 440 | +2.9%, +19 MB (4.5%) |
| Threat IPs code itself, workers 1 (timed): thin_add 53 480 calls, IpPart.add 6 822 sessions, close and thin files, build, finish | - | 0.12 + 0.41 + 0.07 + 0.74 + 0.006 = 1.35 s | 1.8% of detect |
| `SessionAcc.add` micro-benchmark (requests/s) | 1 479 606 | 1 367 848 | -7.5% (about 55 ns a request: the three counters and the resource ids) |
| report: `ips` block | - | 1.8 MB of 70.8 MB (JSON) | +2.6% |

So the design target (under 5% of detect) holds for the work itself; wall-clock differences of
single bench runs are within this machine's noise. Memory stays bounded as designed: the
parent holds the kept partials only.

**IPS v5** (section 30): `rows[].classify.react`, the address's folded reaction-to-failures
results (sessions assessed and not, family and partial counts, fired and contra counts, the best
session, at most 8 missing codes, raised). It is read from the packed words on the lives.

### 25.5 Azure resources

Web records name their Azure resource (`resourceId`; Log Analytics `_ResourceId`). Until IR 1
the parser and the IR kept only its last segment (`resource`: the Front Door profile, the APIM
service, the App Service site). Now the whole id is carried as well:

* **Parser.** `WebRequest.resource_id` and `WafHit.resource_id` (last fields, default "") hold
  the resourceId lower-cased; one longer than `RID_MAX` (512) keeps only its last segment.
  `resource` is unchanged: `_resource(_resource_id(x)) == _resource(x)` for every `x`, so every
  existing use of the profile, service or site name behaves as before. A WAF-only request takes
  its WAF record's id.
* **`parse_resource_id(rid)`** -> `{subscription, resource_group, provider, name}`, lower-case.
  `/subscriptions/<s>/resourceGroups/<g>/providers/<ns>/<type>/<name>[/...]` gives provider
  `<ns>/<type>` and the top-level resource's name (an App Service slot's segments are ignored);
  each part is null once the id stops being well formed (missing, a bare name, an empty
  segment, no leading slash, longer than `RID_MAX`, not a string). It never raises. The values
  are untrusted text: the report carries them as data, the UI escapes them.
* **IR 2.** The web `resourceid` slot type is `rid`: the whole id lower-cased (SPL
  `lower(...)`; `ir._reduce_rid`), no longer its last segment. `IR_VERSION` is 2. An IR 1 file
  still reads: its slot holds the last segment, which the parser reads as the same `resource`
  and a `resource_id` with no parts, so every report field but the resource tables is
  identical (`tests/test_resources.py` runs the live day as IR 1 and IR 2).
* **Sessions.** `SessionAgg.resource_ids` (`ip:` sessions only, other views stay empty):
  `"<cat>|<resourceId>" -> [requests, blocked]`, cat `afd`, `apim` or `app`; WAF-only requests
  count under `afd`, so a WAF record belongs to its Front Door profile and its blocks are the
  profile's `blocked`. A front request also credits the backend a join tied it to:
  `WebRequest.origin_rid` is `"apim|<id>"` of the APIM row of an exact Front Door join (join
  2) or `"app|<id>"` of the App Service row of a heuristic join (joins 3 and 5, through
  `Patch.origin_rid`), counted as one request, never blocked (it reached the backend). Joined
  rows themselves sit in `origin:` or `key:` views, or (an APIM row with no key) in the same
  `ip:` session, so an APIM row with `corr == "exact"` is not credited again. Without this, an
  attacker reaching an API or a site through Front Door listed only the Front Door profile
  (review resources-only-front-record). At most `RID_SESSION_CAP` (32) ids per session, the rest under
  `"(other)"`, which the report ignores. Aggregate files from before have none (empty tables).
* **Correction (section 27.3).** As first built, the App Service backend of an exactly joined
  APIM request was credited through the APIM row's own `origin_rid` (its join-5 patch), so it
  reached the attacker's `ip:` session only when the APIM row sat in it (no subscription key);
  with a key, the APIM row is in a `key:` session and the site never showed in the address's
  resources (measured on the e2e estate: all 3,787 exactly joined APIM rows were in `key:`
  sessions). The Front Door row now also carries that backend as `WebRequest.origin_rid2`
  and credits it like `origin_rid`; the exactly joined APIM row is no longer credited at all.
  `report.ips.rows[].resources` and `totals.resources` gain the site where such traffic
  exists (the demo: 203.0.113.88 lists orders-api), so `report.ips` digests change. The rid
  vector grew from `[requests, blocked]` to the 17 slots of 27.4 (the first two unchanged),
  and backend credit counts with the backend's status (`origin_status`).
* **Type.** By the provider when it is a known one (`microsoft.cdn/profiles` and
  `microsoft.network/frontdoors` -> `frontdoor`, `microsoft.network/
  frontdoorwebapplicationfirewallpolicies` -> `waf`, `microsoft.apimanagement/service` ->
  `apim`, `microsoft.web/sites` -> `appservice`), else by the category (`afd` -> `frontdoor`,
  `apim` -> `apim`, `app` -> `appservice`). Front Door Standard/Premium WAF logs carry the
  profile's id, so `waf` appears only when a record names a WAF policy resource.
* **`report.ips` rows** gain `resources`: up to `RES_ROW_CAP` (16) entries `{id, type,
  subscription, resource_group, provider, name, requests, blocked}` sorted by (-requests, id,
  type), and `resources_more`, the number not listed.
* **`report.ips.totals.resources`** = `{total, rows, subscriptions, resource_groups}`, over the
  addresses with a row (thin addresses carry no ids): `rows` (top `RES_TOTAL_CAP` = 100 by
  (-requests, id, type)) `{id, type, subscription, resource_group, provider, name, requests,
  ips, malicious_ips, blocked}`; `subscriptions` (top 50) `{subscription, requests, ips,
  malicious_ips, blocked, resources}`; `resource_groups` (top 100) `{subscription,
  resource_group, requests, ips, malicious_ips, blocked, resources}`, both sorted by
  (-requests, keys with null as ""). `ips` counts each address once per subscription or group.
  `malicious_ips` is null until `finish`, which counts the likely-malicious rows listing the
  resource (or one in the subscription or group): exact unless such a row lists more than 16
  resources (`resources_more`) or the anomaly cap cut rows (`verdicts_complete`).

## 26. CISA rule indicators (`webprint/rules`, `cisa.py`)

webprint vendors CISA's Sigma rule 261455 r1v1 ("Detects ARTEX Framework IOCs and TTPs",
TLP:CLEAR, level high) and matches its keyword lists against every record the engine reads.
The rule is data: it is never executed, its values never leave the report's indicator table,
and only indicator **ids** travel through the pipeline. The browser port is `engine/cisa.js`;
the shared contract (IR slot, SPL, parity) is `splunk/DESIGN.md` section 24.

### 26.1 Vendoring and the compiler

```
rules/sigma/cisa/261455/
  CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR.txt   the rule, byte for byte (.gitattributes -text)
  provenance.json                              source URL, ref, retrieval date, sha256, licence
  overrides.yaml                               reviewed category / mode / confidence of the
                                               free-form values (keywords_other, keywords_1)
webprint/rules/
  sigma.py      keyword lists and the condition (and/or/parentheses, `1 of x*`; `not`,
                field selections and unknown lists are errors), DNF
  compile.py    the table (format 1): ids, categories, modes, confidence, needles, clauses,
                field map, coverage; errors for non-NFC, newline/`$`, cased non-ASCII,
                control characters, short alphanumeric substring needles, unreviewed values
  egress.py     shared-egress ranges (Cloudflare WARP / 104.16.0.0/12 ...)
  compiled/c261455.py   GENERATED: the canonical table text, parsed at import
  __main__.py   python -m webprint.rules (also `webprint rules`)
NOTICE          CISA attribution (US Government work, TLP:CLEAR)
```

`webprint rules compile` writes `compiled/c261455.py`, the browser copy
`splunk/ui/src/engine/generated/cisa_c261455.json` and `macros.conf`. The browser copy is the
wp-r18-v1 wrapper `{encoding, prefix, digest, table}` (`compile.encode_table`): every string
value ROT13/ROT5 with `.` and `~` swapped, reversed by code point; self-inverse, so the engine
decodes it at its first matcher (`splunk/ui/src/engine/r18.js`). It keeps the indicator values
out of the packaged files in plaintext for antivirus heuristics (splunk/APPINSPECT.md "AV /
Defender hygiene") and is not a security control. `digest` stays the sha256 of the plaintext
canonical table, so the tag does not change. `check` verifies the
sha256, a byte-identical recompile, the overrides and the egress agreement; `list [--json]`,
`show ID`, `vectors [--write]` (the frozen vectors, copied to
`splunk/ui/test/fixtures/cisa_vectors.json`) and `test FILE...` (ids per raw record). The table
digest (sha256 of the canonical table) names the revision: tag `c261455@<digest12>`.

Ids are `c261455:<n>`, n the 1-based position across the lists (`--keep-ids` keeps the numbers
of a previous table and records retired ones). 454 indicators: account 48, banner 8, cmdline
12, commit 3, domain 12, favicon 3, file 12, hash 86, header 2, ip 209, ja4 5, query 2, repo 6,
string 13, token 3, tool 23, ua 7. Modes: ipv4 207, ipv6 2, hash 89, domain 12, token 92,
substring 52. Shared egress: `:131 :138 :139 :140`.

### 26.2 Matching (`cisa.Matcher`)

* **Event** (per source, `FIELDS` in the table): T text fields, O opaque fields (Authorization,
  Cookie; only needles of 16+ characters), I IP fields with an engine role, S slot-only IP
  fields (KV `identity.claim.ipaddr`, Defender `*RemoteSessionIP`, emitted as `id@a`). Web
  sources use the parser's own case-insensitive key lookup; `resourceId` is never matched.
* **Fold**: ASCII A-Z plus the table's `fold_extra` = {U+212A KELVIN SIGN: `k`, U+017F LONG S:
  `s`}: Splunk's caseless `match()` folds exactly these two onto an ASCII letter (docker e2e,
  Splunk 10.6, `splunk/docker/RESULTS.md` step 4c), so every engine does (vector
  `fold_kelvin_sign_folds_to_k` matches `:338`). U+0130 and U+0131 do not
  fold; other letters cannot meet an ASCII needle.
* **Modes**: `token` (alphanumeric boundary on a side whose needle edge is alphanumeric;
  keywords_2 also counts `_`), `substring`, typed `ipv4` / `ipv6` / `hash` / `domain`; left
  boundaries are escape-aware (`%40`, `%2F`, `%3D`, `%20` before a needle count as a boundary).
* **Gate and scan**: the gated needles per field value (O fields: the opaque ones), an
  `lru_cache` for values shorter than 512 characters. The scan is by occurrence, not by needle:
  Python groups the needles by first character (one trie regex and one trie per group; a
  literal first character lets the regex engine skip fast) and walks each start a group's regex
  finds in its trie; the browser tests the one trie gate and then enumerates the starts with it
  as a lookahead. Every occurrence is confirmed with its mode's boundaries, so the work grows
  with the occurrences, not with one `find` per needle over the whole value (review F4: a long
  unique URI or UA with `artex` in it cost 834 µs/record in Python and 598 µs in the browser;
  now about 370 and 250, against 75 / 8 with CISA off). keywords_3 (`session`) has no gate and
  is tested only after keywords_4 hits.
* **Object and array values** are matched as compact JSON exactly as Splunk's `json_extract`
  writes them (`cisa.splunk_json`): `ensure_ascii` off, but U+0008 as `\u0008` (not `\b`) and
  U+2028 / U+2029 escaped (a docker check of 170 characters: the only three that differ). A
  needle right of such an escape then has a hex digit as its left neighbour in every engine,
  so the SPL slot and the Python / browser slot agree (review F3).
* **Slot-only IP fields** (S) use an anchored regex with an ASCII port, `(?::[0-9]+)?`, in all
  three engines (PCRE's `\d` is ASCII; review F5).
* **Clauses**: keywords_1 + keywords_2 in one record is strong with `UNTRUSTED_OUTPUT`, else
  medium; keywords_3..7 together is strong. A k2 id alone is dropped (clause filter).
* **Cap**: 64 ids per record, by priority tier (high or strong-clause member, medium, low),
  then id number; emitted in id-number order.
* **Strength** (record, request, session): strong if any high-confidence hit, a strong clause,
  or medium hits in two or more categories; medium if any medium hit or a medium clause; weak
  otherwise. A listed address mentioned in text is medium, a shared-egress one low (as egress.py
  weighs it: shown, never an anomaly on its own; review F2); a role (`@a`, `@c`) is low.
* Throughput (synthetic estate, 167 466 records, parse only, one core): 18.7-20.2 µs/record
  with CISA off, 32.8-36.9 µs/record on (about +14 µs, +60-90 %); the matcher's event extraction
  dominates (pre-split field plans). Design budget: <= 100 µs all-unique values.

### 26.3 The item field `ioc` and IP roles

`WebRequest`, `WafHit` and `ExtraEvent` end with `ioc: str = ""`: ids `<id>[@a|@c]` joined by
`;`, sorted by id number (`cisa.merge`: one entry per id, `@a` > `@c` > a text mention).

* Parser: `cisa.record_slot` (the slot ids, text and S fields) before any redaction. Every
  record with hits is counted: `cisa_records`, `cisa_records_<src>` and per id
  `cisa_hit:<id>|<src>` (text ids plus the listed addresses of the record's IP fields; the
  per-id counters leave `parse_stats` for `report.cisa.indicators[].by_source`).
* Web roles (`correlate.premark` -> `_ioc_roles`, after the X-Forwarded-For trust): the
  request's best address (`best_ip`: Front Door socket IP, else a trusted forwarded hop, else
  the logged client IP) is `@a`; the other listed IP fields (client IP, socket IP, every logged
  XFF hop) are `@c`. Join 1 merges the WAF rows' ids into the access row they judged (and a
  WAF-only request takes the union of its rows); join 2 merges the Front Door socket address
  into the exactly joined APIM row as `@a`.
* Extras (`parse_extra`): the slot merged with the record's own roles (sign-in `ipAddress`, KV
  `callerIpAddress`, Graph `ipAddress`, audit initiator `@a`; other IP fields `@c`).
  **Keep rule**: a record a cheap reject would drop (`extras_rejected_parent`/`_child`,
  `_kv_*`, `_audit_op`) is kept as `kind="ioc_event"` when its slot or the anchored IP-set
  test hits (`extras_kept_ioc`); the IR's `~drop` rows use the same test.
* `cisa_suppress` (`[{id, sources?}]`) silences an id for some sources; silenced slot ids are
  counted `cisa_suppressed` (role ids of web requests are dropped silently).

### 26.4 Stored key, redaction and the IR

* `redact_record` / `redact_extra` compute the slot on the raw record and write
  `webprintCisa = "" | "<tag>|<ids>"` on every record they emit (`webprintcisa` is in
  `_ENVELOPE`). A record with the key is never matched again: the ids are validated
  (`CELL_RE`, unknown ids dropped); another table digest is ignored (`cisa_stale_key`), a
  malformed key too (`cisa_bad_key`). Old sink files without the key are re-evaluated on the
  redacted text (documented limitation). No redaction mask string hits the table (test).
* IR v3 (`ir.IR_VERSION = 3`, `NSLOTS = 30`, `IOC_SLOT = 29`): `project_record` writes the
  cell into f29; `row_to_record` writes `webprintCisa` from f29 on every row; the `~end` row's
  f29 is the tag (`off` from the `_nocisa` macros). `read_ir(slices=True)` yields one
  `webprint:slice` record per complete file, counted by the parser as `cisa_slices_on`, `_off`,
  `_stale` or `_untagged` (IR v1/v2), from which `cisa.status` derives `report.cisa.status`
  (`on`, `off`, `partial: <reasons>`). `report_base` then drops `cisa_slices_on` from
  `parse_stats`, so a run on complete IR slices and the same run on raw records keep identical
  reports (`ipstats.build` reads the status from `report.cisa`).

### 26.5 Engine effects

* **Session summary** (`aggregate.SessionAcc.cx`, a `cisa.SummaryAcc`; `SessionAgg.cisa`):
  `{"cats": {cat: [high, medium, low]}, "roles": [attributed, shared, claimed], "clause",
  "ids" (<= 32 by priority, id order), "req", "first", "last", "authorized"}`; counters are
  requests, strength is recomputed from them, never from the capped ids. APIM rows with an
  exact Front Door join are skipped in `ip:` views (the Front Door row carries their ids).
* **Sessionizer** (`sessionize.cisa_keep`): an `ip:` session under `min_events_ip` is kept when
  its summary qualifies (medium / strong, or an attributed non-shared address); weak-only ones
  stay thin and are counted through `ipstats` `T_CISA`.
* **Signal** `cisa_ioc` (appended last to `SIGNAL_KINDS`): severity 3 strong, 2 medium, 1 weak
  or authorized; text names categories and roles only; details are the ids; tags `cisa:<cat>`,
  `cisa:<strength>`, `cisa:ip_attributed|ip_shared|ip_claimed` (none when authorized) and
  `cisa:authorized`; refs from `catalogue.CISA_CATEGORY_IDS`.
* **Pattern** `cisa_artex_ioc` (attack): any of `cisa_ioc` severity >= 2 or tag
  `cisa:ip_attributed`; support weights total 0.2 so the match alone scores 0.83. A matched
  `cisa_artex_ioc` at or above `pattern_flag_score` is flagged PATTERN even below high
  confidence and wherever it ranks (a browser session from a listed address; its score is
  carried as the 7th element of the live `pat` tuple). Ranking (`Matcher.match`): when
  another attack/abuse pattern matched, `cisa_artex_ioc` sorts by `min(its score, the best
  other attack/abuse score)` and after a pattern with an equal key; so an indicator hit adds
  to the verdict without replacing the behavioural attribution (top pattern, the session's
  attack `pat[1]`, Threat IPs `attacks`, MITRE, campaign key `P`). Scores, confidence and
  margins are unchanged.
* **Campaign signature** `P` (`patterns.sig_attack`, `summary()` / `PatternRun._cand`) never
  comes from an indicator: it names the best attack/abuse match other than `cisa_artex_ioc`,
  else `anom:<strongest signal other than cisa_ioc>`, else `-`. Indicator ids never link
  campaigns on their own (review F1: before, weak IP-only sessions from listed addresses were
  banded with a strong ARTEX actor through `P=cisa_artex_ioc` and inherited its campaign,
  joined stages and corroboration, lifting the cap of 6). `campaign.cisa` stays the union of
  the members actually linked by behaviour.
* **Catalogue** CISA-001..013 (CISA-013 favicon / git / banners: gap).
* **Verdict** (`analyst._factors`): strong +4; medium +2 corroborated, +1 not; weak with an
  attributed non-shared address +2; other weak +0; cap 6 ("CISA: IP-only or low-confidence
  match without behavioural corroboration; ...") for weak or medium without corroboration;
  authorized (`cisa_authorized` `{cidr | identity, ua?, until?}`, a UA-only entry is a config
  error): the `cisa_ioc` severity is not added, factor 0 "Authorized ARTEX testing
  (cisa_authorized)". Corroborated (`analyst.cisa_corroborated`): a non-churn signal other than
  `cisa_ioc` with severity >= 2, an attack pattern other than `cisa_artex_ioc`, a kill-chain
  stage beyond the web, or two or more CISA categories. Actions: block and hunt (strong), do not
  block on this match alone (weak / medium), shared-egress warning.
* **Anomaly** `cisa`: `{"tables", "ids", "categories": {cat: requests}, "strength", "ip":
  "attributed|shared|claimed|", "clause", "corroborated", "authorized"}`.
* **Episodes** (`extras.EpisodeAcc.cx`, ids <= 16): an episode with a qualifying summary
  qualifies; its dict gains `cisa` (summary fields plus `categories`, `strength`, `ip`) only
  when it has hits. **Campaigns** gain `cisa` (`cisa.union_cisa` of member sessions, merged
  campaigns and joined episodes; ids <= 32; idempotent: counters take the maximum, not the
  sum, because a campaign re-absorbs its members on every detect); indicator ids never link
  campaigns.
* **Baseline**: sessions with strong or medium hits are never learned (`cisa_excluded`).
* **Prompt**: `EVIDENCE_KEYS` gains `cisa`, sent as `{id, category, confidence}` triples and
  `[category, requests]` pairs, never values; `CISA_CONTEXT` (a hand-written constant) is
  appended to the context. No rule text enters a prompt.

### 26.6 `report.cisa` and `report.ips`

`report.cisa` (`cisa.report_base`, filled by `ipstats.build`, `cisa.report_final`):

```
{"status": "on" | "off" | "partial: ...",
 "tables": [Matcher.meta(): tag, prefix, digest, rule{...}, provenance, indicators,
            by_category, coverage, not_observable],
 "hits": {"records", "requests", "by_source": {src: records}, "by_category": {cat:
          {"requests", "sessions", "ips"}}, "by_strength": {"strong", "medium", "weak"}
          (sessions), "sessions", "ips", "ips_attributed", "ips_shared_egress", "ips_claimed",
          "extras_events", "weak_only_sessions", "suppressed", "authorized_sessions"},
 "indicators": [{"id", "list", "category", "confidence", "value", "by_source", "sessions",
                 "ips", "first", "last", "shared_egress"}]}   # hit ids, id order, <= 500
```

With `cisa_rules: []`: `{"status": "off", "tables": [], "hits": null, "indicators": []}`.
`records` / `by_source` count parsed records (text ids and listed IP fields); the session,
request and address fields come from the web `ip:` sessions (kept and thin), so a request seen
by Front Door and the WAF counts once; extras-only addresses are in `extras_events` and the
indicators' `by_source` only.

`report.ips` (`IPS_VERSION = 2`): `rows[].cisa` (`cisa.ip_row`: ids <= 16 by priority, `ids_more`,
`categories`, `strength`, `attributed`, `claimed`, `shared_egress`, `authorized`, `requests`,
`first`, `last`, or null), `totals.cisa` (null when off: `tables`, `status`, `ips_matching`,
`ips_qualifying`, `ips_strong|medium|weak`, `ips_attributed`, `ips_shared_egress`,
`ips_claimed`, `ips_authorized`, `thin_ips`, `requests`, `by_category`), `caps.cisa =
IPS_CISA_MAX` (2000), `other.cisa_ips`, `data.cisa`. The keep set is anomalous addresses, then
CISA-qualifying ones (strength, requests, address; beyond the cap they compete for the top),
then `IPS_TOP` by requests. `IpAcc.cisa` and the thin tally's `T_CISA` (index 11) hold
`cisa.ip_new()` tallies (`sum`, `ses`, `auth`, `cats`, `ids`).

### 26.7 Configuration and CLI

`cisa_rules: ["c261455"]` (`[]` or `--no-cisa`: off), `cisa_authorized`, `cisa_suppress`
(validated by `config.check_cisa`), all in the config hash. `webprint rules ...` as 26.1.
Tests: `tests/test_rules.py` (vendoring, compiler, CLI), `tests/test_cisa.py` (vectors,
boundaries, random tokens, redaction, IR, roles, engine verdicts, report, prompt).

## 27. Asset engagement (`assets.py`, `report.assets`)

For each Azure resource on the request path (Front Door, its WAF, APIM, App Service), the
Assets tab shows which risky addresses and campaigns engaged it, how far they got (Seen /
Denied / Got through) and how that changed over the window. `report.assets` (version 1) is
built by the same stages as `report.ips` (section 25); `report.ips` itself is unchanged apart
from the 25.5 correction. The JS engine (`splunk/ui/src/engine/assets.js`) must give the same
canonical bytes; workers=1 and workers=N give the same block.

### 27.1 Placement

| Stage | Change |
|---|---|
| JOIN (`correlate`, the streaming `Correlator`, the plan's T-JOIN/B-JOIN) | `WebRequest.origin_rid2` (27.3) |
| REDUCE `SessionAcc.add` | the 17-slot rid vector, `EdgeAcc.rks`, per-rid WAF rule labels (27.4) |
| `SessionAcc.finish` | `SessionAgg.edge_rm`, `SessionAgg.rid_rules` (last fields) |
| REDUCE thin tally (`ipstats.thin_add`) | `T_RID = 12` (after `T_CISA = 11`) |
| FPRINT `IpAcc.add` / `merge` / `to_tuple` | `IpAcc.cells` (27.5), index 32 of the spill tuple |
| parent `ipstats.build` stream | `assets.AssetPop.add` per address, regular and thin (27.6) |
| parent `ipstats.build` tail | `report["assets"] = assets.build(...)` (27.7) |

`Config.assets_enabled` (default true): false gives `report.assets = null`, and `IpPart` keeps no
cells (the thin `T_RID` pairs are still tallied; they are small).

### 27.2 Constants (echoed in `caps`)

`ASSETS_LAYER_ROWS 12`, `ASSETS_COLS 128`, `ASSETS_CELLS 1000`, `ASSETS_KMV 64`,
`ASSETS_RULES 4`, `ASSETS_RULES_KEYS 256`, `ASSETS_MITRE 6`, `ASSETS_HOSTS 4`,
`ASSETS_POP_MAX 10000`, `ASSETS_GROUP_SAMPLE 8`, `ASSETS_SERIES_MAX 400`,
`ASSETS_THIN_RIDS 4`, `ASSETS_CAMP_ITERS 16`; `aggregate.RID_RULES_CAP 256`. Every cap is read
at call time (`run_case`'s `assets_caps` overrides them for the vectors).

### 27.3 `origin_rid2` (JOIN)

`WebRequest.origin_rid2: str = ""` is the last field (after CISA's `ioc`; the JS row array has it
at index 53). An exactly joined APIM row (join 2, `corr == "exact"`) gets its `origin_rid`
("app|<id>") from a join-5 patch; the same value becomes `origin_rid2` of its Front Door row
(the access row whose `tracking_ref` is the APIM row's `ref`, `origin_rid` starting with
`"apim|"`, `correlate.rid2_target`). With several APIM rows for one reference, the first in
(ts, id) order that has an `origin_rid` wins. In all three plans:

* **Reference `correlate()`:** a post-pass after the patches.
* **Streaming `Correlator`:** `fdref[tracking_ref] = [front id, (ts, id) of the APIM row that set
  it]`, filled when the t: group closes; `_rid2` runs after the close (deferred patches) and
  after each `_match_apps` patch, while the front row is still pending (`join_ttl >
  B_HORIZON`). A front row already released is counted in `stats.assets_rid2_missed` (the
  live pipeline only). `fdref` is pruned to pending rows when it grows past 4096 + 2 × pending.
* **Parallel plan:** T-JOIN puts the Front Door row's primary view on the APIM row's fact,
  `BFact.front = (group, entity, ts, id)`; `_match` copies it to the `Patch`. B-JOIN emits the
  APIM patch as before (with `front` cleared) and, when the patch has an `origin_rid`, a second
  `Patch(front..., origin_status=0, sub_status="", origin_rid, rid2_only=True)` to the Front
  Door row's partition at rank 0 with seq `(1, APIM ts, APIM id)`, after that row's own patch
  (seq `()`) and in APIM (ts, id) order. REDUCE now keeps a list of the patches waiting for one
  request and applies them in order; `apply_patch` of a `rid2_only` patch sets only
  `origin_rid2`, and only on a `rid2_target` row that has none yet. A `rid2_only` patch whose
  target was not emitted (a targeted run) is dropped without counting `patch_orphans`.

A front row can also take a join-3 App Service patch (an App Service row on the APIM gateway
host and path) that replaces its `"apim|"` `origin_rid`. Then it is no longer a `rid2_target`
and carries no `origin_rid2`, as in the reference: an ordinary `apply_patch` clears an
`origin_rid2` the row no longer qualifies for (whatever order the two patches arrive in), and the
streaming `_rid2` skips a front row that is not a `rid2_target`. The JOIN vector has this case.

`report.ips` changes where such traffic exists (25.5 correction).

### 27.4 REDUCE: the rid vector, `edge_rm`, `rid_rules`

`SessionAgg.resource_ids` values (`ip:` views) are `assets.R_*`:

```
0 R_REQ  1 R_BLK  2 R_OK  3 R_OAB  4 R_JOIN  5 R_2XX  6 R_3XX  7 R_4013  8 R_404
9 R_4XX (other 4xx)  10 R_5XX  11 R_0 (none or < 200)  12 R_WDET  13 R_FIRST  14 R_LAST
15 R_IOC  16 R_IOCQ
```

* **Front credit** (`r.resource_id`, key `"<cat>|<id>"`, WAF-only rows under `afd`): status
  `r.status`, blocked `w.blocked`, ok `200 <= s < 400 and not blocked`, `R_OAB` ok and the
  session's first block (after this request updated it) is set and `ts >= fb`, `R_WDET`
  `w.matched and not w.blocked`.
* **Backend credit** (`r.origin_rid` and `r.origin_rid2`): status `sb = r.origin_status or
  r.status`, ok `200 <= sb < 400 and not blocked`, `R_JOIN` +1, never blocked, no detect.
* An APIM row with `corr == "exact"` gets no credit at all (its front row carries it).
* **CISA** (`p.cisa` on and `r.ioc` set; `aggregate._ioc_rank`): `inf = m.info(r.ioc,
  r.category)`, content categories `inf.cats` without `"ip"` (the roles `@a`/`@c` and text
  mentions of listed addresses: an address is a column property, never a per-resource reason),
  `iocr = RANK[strength_of(cats, inf.clause if cats else "")]`. `Info.strength` is not used (it
  includes the IP categories). Then **a qualifying hit (`iocr >= 2`) that was WAF-blocked or
  authorized (`cisa_authorized`, the test `SummaryAcc.add` gets) drops to `iocr = 1`**: it did
  not get through, and authorized testing never raises severity (26.5). `R_IOC` +1 when
  `iocr >= 1`, `R_IOCQ` +1 when `iocr >= 2`; both front and backend credit get it. The ids of
  an exactly joined APIM row are already merged into its Front Door row (`aio`, join 2), so the
  front row's `ioc` is the request's full set.
* `R_FIRST`/`R_LAST` are min/max ts (a new key starts with both = ts). Cap and `"(other)"` as
  25.5.
* **`rid_rules`:** front credit with `w.rules`: `_rule_labels(w.rules, w.groups)` counted per
  key (not `(other)`) among the `RID_RULES_CAP` smallest labels. The rule hits the cap drops
  (a refused label's count, or an evicted label's count) travel as `rid_rules["\x00"] =
  {"hits": n}` (`aggregate.RULES_OVER`, only when n > 0; it is no rid key and sorts first), and
  FPRINT adds them to `dropped.rules_over`. Counting dropped hits rather than refusals makes the
  number order-free: the kept labels and their counts do not depend on the arrival order, so
  neither does the total less the kept.
* **`edge_rm`:** `EdgeAcc.rks` lists the keys an edge's requests credited (first seen); at
  finish `edge_rm[i]` (aligned with the sorted `edges`) is a uint32 mask, bit j for the j-th
  key of `sorted(k for k in resource_ids if k != "(other)")` by code point (at most 32 keys,
  so bit 31 is used: JS must keep it unsigned). Non-`ip:` views emit `[]` / `{}`.

`SCHEMA_VERSION` is unchanged: `from_dict` of an aggregate without the fields gives `[]`/`{}`,
and a 2-slot rid vector or an `edge_rm` not aligned with the edges makes the session
**partial** in the cells (27.5).

### 27.5 FPRINT cells and the thin tally

`IpAcc.add` ends with `assets.cell_add(cells, agg, att, fbs0, start bucket)`: per non-`(other)`
key one cell = the rid sums (`R_FIRST` min with 0 = unset, `R_LAST` max) plus `C_SAB` (the
address-level success-after-block stream per rid, from the stream state before this session),
`C_W2S` (COR-003 entries whose ok edge carries the rid), `C_PART` (sessions without detail),
`C_KMV` (KMV(64) of `path_hash(host|METHOD route)` over non-static, non-`(other)` edges carrying
the rid; `path_hash` = `fmix32(crc32(utf8))` without the cache), `C_BK` (requests by start
bucket), `C_ATT` (`{first attack id: [requests, ok]}`), `C_RULES` (the session's `rid_rules`,
256 smallest), `C_HOSTS` (the `ASSETS_HOSTS + 1` smallest hosts: the detail lists 4 and the
fifth says the list is cut, `hosts_more`). `cells["\x00"] = [rid_other_requests, rules_over,
partial_sessions]`, `rules_over` being rule hits dropped by a label cap (REDUCE's, carried in
`rid_rules["\x00"]`, the cell's in `cell_add` and in a partial merge). Merges are order-free;
`to_tuple` appends `cells` (index 32) and `from_tuple` pads `{}` for older spills.

Thin tally `T_RID` (index 12): `{key: [requests, blocked]}` of the `ASSETS_THIN_RIDS` smallest
keys; evicted keys and `(other)` go under `"(other)"`. `thin_records` writes sorted pairs;
`add_thin` pads `None` at 11 and `{}` at 12 for older records. Thin pairs feed the population
and "other" only, never cells.

### 27.6 Rows and the population

`AssetPop.add(addr, acc, an[addr], regular)` over every address of the parent stream: cells
first, then thin pairs (a pair counts once in `ips` and the outcome pairs; thin requests and
blocks add to the sums even when a cell exists, and an address whose cell has no block but
whose thin sessions were blocked counts in `ips_blocked`). The population keeps the
`ASSETS_POP_MAX` smallest keys; `dropped.resources_over` is the number of other keys (each
counted once, refused or evicted), the same in any order. A thin-only address without a resource id
counts in `dropped.thin_no_resource`. Layers: 0 frontdoor, 1 waf, 2 apim, 3 appservice, 4 other
(by `ipstats.resource_entry(key)["type"]`; `by_category` when the provider is not one of the
five known). Row kinds: `real`; `waf_only` (a WAF policy id from unjoined WAF records); `virtual`
(`"waf@" + <frontdoor key>`, "WAF on <profile name, else its id>", one per Front Door key with
WAF-judged traffic, only when `data.waf`: a virtual cell is derived from the Front Door cell
when `blk + wdet > 0`, requests `blk + wdet`, 401/403 `blk`, tier capped at Denied); `folded`
(`"(more):<layer>"`, beyond `ASSETS_LAYER_ROWS` per layer, ranked by (-anomalous IPs, -risk,
-requests, key)). Row fields as the frozen contract: identity, `ips`, `thin_ips`,
`anomalous_ips`, `requests`, `blocked`, `ok`, `joined`, `waf_detect`, `blocked_share` (null on
apim/appservice and virtual rows), `denied_share` (% 401/403), `ips_blocked`, `sab`, `sab_ips`,
`w2s_ips`, `through_not_anomalous`, `partial_ips`, `cisa_ips`, `paths`/`paths_exact` (KMV),
`outcome_pairs` [seen, denied, through], `risk`, `band`, `join_partial`, `series` (anomalous
addresses' requests by bucket, `series_step` buckets per point, at most 400 points).

**Outcome per cell** (`assets.outcome_of`, flag bits): red (Got through, tier 3) W2S 1,
ATT_OK 2 (a flagged attack session got 2xx/3xx here), CISA 4 (gate and `R_IOCQ > 0`); amber
(Denied, tier 2) BLOCK 8, AUTH 16 (401/403), DETECT 32, ATT 64, SAB 128 (▲); CISA_WEAK 256
(gate, `R_IOC > 0`, not CISA: ◇ "CISA indicator, not a through reason: weak, WAF-blocked or
authorized"), JOINED 512, 5XX 1024 (`10 × 5xx > requests`), PARTIAL 2048 and VIRTUAL 8192
(both cap tier 3 to 2), PATHS_EST 4096. Else tier 1 (Seen) when there are requests. The gate
is `data.cisa` (`report.cisa.status` "on" or "partial..."; computed once before the stream).
The words "breach"/"breached" are never used.

**Risk** (integer): `min(100, 6·lv(through) + 3·lv(denied) + 2·lv(anomalous) + 30·through //
ips + 10·(sab > 0) + 15·(cisa_ips > 0))`, `lv` = bit length; band high ≥ 60, medium ≥ 30, low
> 0, none; null in targeted runs.

### 27.7 Columns and cells

Candidates are the kept `report.ips` addresses (anomalous, then CISA-qualifying, then top) with
a cell on a kept row. Campaign collapse: campaign ids from `prun.member_of` with `merged_into`
chains resolved; each address joins its campaign with the most candidate members (ties: id),
iterated to a fixed point (16 rounds at most); groups of one dissolve. Columns are sorted by
(-min(anomalous, 1), -worst tier, -CISA rank, -max severity, -anomalies, -requests, key) and
taken while `len(cols) < ASSETS_COLS` and their cells fit in `ASSETS_CELLS` (whole columns;
later columns are still tried). Column fields `kind, key, members, anomalous, max_severity,
outcome, cisa, cisa_attr, requests, sab`, with `cisa = RANK[summary_strength(ip_cisa(acc)
["sum"])]` and `cisa_attr = sum["roles"][0] > 0`. Cells `row, col, outcome, flags, requests,
blocked, paths, ips` sorted by (row, col), with a sparse `detail` (non-zero sums, first/last,
`oc`, top-4 rules by (-n, label) + `rules_more`, ATT&CK ids (6) + `mitre_more`, hosts (4) and
`hosts_more: true` when the cell saw more; `ok`/`sab` null when `partial`).

A cell can merge several keys: a campaign's members, and on a folded row every key of the row
an address engaged (a virtual WAF key and a WAF policy key on `(more):waf`, too). Each key is
judged alone, as `AssetPop` counted the row's `outcome_pairs`: the cell's tier is the worst of
the keys' own tiers and its flags their union (so `VIRTUAL` and `PARTIAL` cap only their own
key, and the result does not depend on which key sorts first), and `oc` counts the
address-resource pairs by tier whenever more than one key merged (a group, or a folded row).
So "other" = `outcome_pairs` - Σ `oc` is exact and never negative.

`ip_rows` (`{address: [row index...]}`, sorted): for a kept `report.ips` address whose
`rows[].resources` list is cut (more than `RES_ROW_CAP` = 16 resources), every kept, not folded
row it engaged (a virtual row through its Front Door key with blocked > 0). The Threat IPs
resource filter matches `rows[].resources` or this map, so "other → Threat IPs" misses nobody
whose list was cut. Usually empty. The UI orders columns by `max_risk` and derives the
exact "other" column; its optional filter is "Anomalous or CISA" (`anomalous > 0`, `cisa >= 2`
or `cisa_attr`, exactly `cisa.qualifies`). The UI shows every column when a run opens (the
toggle starts unchecked); `defaults.anomalous_only` is still written but no longer read as the
initial state.

Block: `version, unit, t0, buckets, series_step, detail, targeted, partial, reason, data {waf,
cisa}, defaults {anomalous_only}, caps, layers, totals, rows, cols, groups, cells, ip_rows,
dropped`
(`resources_folded, resources_over, cols_cut, cols_cut_ips, cells_cut, rows_not_kept,
rid_other_requests, thin_no_resource, rules_over, partial_sessions`). `reason` is
`"no_addresses"` / `"no_resource_ids"` with empty rows. Targeted runs: `targeted`, `partial =
["campaign", "origin_join", "waf_then_success"]`, `band` null, `join_partial` on App Service
rows, `defaults.anomalous_only` false. Log line (INFO `webprint.assets`): `assets: R rows of T
resources (F folded), C of K columns (X cut, Y cells cut), O requests under (other) ids, P
partial sessions`.

### 27.8 Measured (demo IR, seed 7)

workers=1 and workers=3/4 give the same report. The block is 58 KB (57 KB after 27.11): 6 rows, 128 of 554 column
items kept, cells within the caps; the targeted run's cells of 203.0.113.150 equal the full
run's. The only other report change is the 25.5 correction (203.0.113.88 lists orders-api).
On the e2e estate (prototype, IR 3): REDUCE `add`+`_rid`+`finish` +5% (min of 5 runs; gate
+8%), `SessionAgg` wire +4.4%, FPRINT `cell_add` 23 µs per `ip:` session, parent `AssetPop` and
`build` under 10 ms.
On the docker e2e estate with the built engines (2026-12-19, `splunk/docker/RESULTS.md`): 7 rows
(contoso-fd, shop-fd, WAF on contoso-fd, contoso-apim, shop-web, legacy-reports, orders-api),
128 columns (54 anomalous or CISA), 288 cells, 59 KB; the Python, gpu and js reports are
byte-identical, full and targeted. Python bench before/after (`docs/PERFORMANCE.md` 13): every
stage within noise, REDUCE +2%, peak RSS +19 MB.

### 27.9 Tests and vectors

* `tests/fixtures/assets_vectors.json` (build vectors, 22 cases: `run_case` input plus
  `campaigns`, `merged`, `assets_caps`; expected = canonical `report.assets`). The 15 frozen
  design cases gained `ip_rows: {}`, and `cap_overflow` the `oc` of its folded cells; the
  review added `folded_mixed_tiers`, `folded_virtual_policy_a`/`_b` (the same tiers whichever
  key sorts first), `rules_over_and_hosts_more`, `ip_rows_cut_row`, `pop_over` and
  `thin_blocked_with_cell` (27.11);
  `tests/fixtures/ir/vectors.json` `"assets"`: `"join"` (synthetic records whose correlated rows
  must carry the same `[id, category, corr, origin_rid, origin_rid2]` in every plan) and
  `"aggregate"` (correlated requests as `parser.wire` tuples; the `ip:` aggregates' rid
  vectors, `edge_rm`, `rid_rules`: origin status, the exact-APIM skip, `aio` ids on three keys,
  blocked and authorized strong hits, 32 keys with bit 31, astral order, the rules cap).
  `run_case` returns `assets`, so the `"ipstats"` vectors gained that key (their `aggs` carry
  the two new `SessionAgg` fields).
* `tests/test_assets.py`: the vectors, helpers, outcome tiers, risk, collapse, old spills and
  thin records, the three JOIN plans, `assets_enabled`, the log line, the demo at workers 1
  and 3, "other" never negative, targeted cells equal to the full run.
* Changed expectations: `tests/test_ipstats.py` (a thin record ends with `T_RID`);
  `tests/test_resources.py` (the rid vector is 17 slots, so the per-resource checks compare its
  first two, `[requests, blocked]`, which keep their old values; the APIM service of the
  joined-front test is now credited through the Front Door rows' `origin_rid`, not the exact
  APIM rows, with the same count; the IR 1 versus IR 2 comparison also drops the identity
  fields of `report.assets` rows (`id`, `key`, `name`, `provider`, `resource_group`,
  `subscription`, `by_category`), which hold bare names in IR 1 like the `ips` resource
  fields, and nothing else in the block differs; `tests/test_js_parity.py`
  `test_ir_v1_reads_the_same` strips the same fields in both engines); the demo report and its digests
  (`docs/demo/data`, regenerated: `report.ips` gains the 25.5 correction, and `report.assets`).

### 27.10 The Assets tab (UI)

The review fixes (27.11) in the UI: a cell red only by a CISA indicator reads "IOC reached
(CISA)" (table, detail, tooltip, live text; the tier stays 3) with the reason "the indicator
request was not blocked; its status need not be 2xx"; "Threat IPs row" filters one exact
address (`ip`, chip "address: X"), not the text filter; the resource filter also takes the
row index (`resource_row`, matched through `ip_rows`), and its note says "K match the filters"
once other filters are on; Investigate drops the host filter when the cell's host list is cut
(`hosts_more`); the chart's focus is dropped (and clamped) when the filter or a collapsed layer
changes the grid, and the Table clamps its tab stop; the canvas is `role="application"` with
`aria-roledescription="chart"` (no `aria-describedby` on the live region); both glyphs show
from 16 px cells; light-theme Denied text uses `--cell-denied-text` (#8a5a12, 5.9:1); a
virtual row keeps "WAF on " and its portal link says it opens the Front Door profile; a shared
`#investigate?hosts=` link's name is capped at 80 code points and its hosts apply only to a
search this tab made.

Layout fixes (2026-12-19): the legend is one line of short keys (Seen, Denied, Got through,
IOC reached, ▲ 2xx/3xx after block, ◆ CISA, ◇ CISA not a through reason, – 5xx > 10%, dashed n/a,
the volume steps) and a "What do the colours mean?" disclosure button (`aria-expanded`,
keyboard reachable) whose panel holds the full explanations, built by `legendHelp()` in
`model/assets.js` from the same reason lists as the cell texts. The heatmap's column window
comes from `columnFit()` (`model/assets.js`): the chart box's own width (a ResizeObserver, so
a resize or a zoom recomputes it) less the other bar and the sparklines, as many columns as fit
at the 20 px minimum, the column width stretched to fill (44 px at most); the window keeps its
first column across a resize (`clampWindow()`); the strip drops thin, % 401/403 and paths below
a 1,560 px container (`STRIP_COMPACT_BELOW`) so 1440 px shows 24 columns, not 16. The Table
scrolls sideways inside its card with the Asset column sticky, edge fades over a column cut by
the scroll edge, scroll buttons and "Columns a–b of N shown · other at the end" (or "· other
in view"); a row header cut by its ellipsis carries the full name in its title.

Column count fix (2026-12-19): the Table footer used to count "other" as a column ("of 55")
while the chart's caption counted the shown columns only ("of 54 shown · 128 in report · rest
in other"); with the filter off it read "of 129" against "of 128". The report was right (54
columns pass the filter; `shownColumns` and `otherColumn` agree, both views get the same
`shown`). The footer (`footText` in `AssetTable.jsx`) now counts the shown columns with the
chart's wording (`chartCaption` in `views/assets.jsx`) and names "other" separately ("other in
view · 54 columns shown" when only other is in view; "54 columns + other" before a measure);
the grid's keyboard clamp and `aria-colcount` still include "other". `ui.test.mjs` and
`assets.spec.cjs` assert the caption's and the footer's "of N shown" agree with the chart
box's `data-shown`. Report output is unchanged.

ES context marks (2026-12-19, section 28.9): with a report that carries `report.context`, the
view offers an "ES context marks" toggle (default by the 30 % rule, kept in `#assets?es=`): ●/○
and `TI` after the address and campaign labels, the third cell glyph slot from 22 px, the
Table's header marks and cell texts, the legend entry and the detail's compact line.

`splunk/ui/src/ui/views/assets.jsx` with `model/assets.js` (pure: decode, UI column order by
`max_risk`, the "Anomalous or CISA" filter, the exact "other", find, cell texts, click
targets; served as the `assets` view query by the worker and the page model alike),
`components/AssetStrip.jsx` (HTML strip, rows of `ASSET_ROW_H` = 26 px shared with the chart),
`AssetTable.jsx` (`role="grid"`, roving tabindex), `AssetDetail.jsx` (pinned detail, text
nodes) and `charts.jsx` `assetEngagementOption` (custom series: outline and fill from the
`--cell-seen/denied/through` tokens of each theme, inner square in 5 log steps, hatch, glyph
slots, focus rectangle, the "other" stacked bar, sparklines, a column window). Investigate
takes `focus.lookupHosts/lookupResource` (kept in the hash `#investigate?hosts=...`) and
`lookup` gains a `hosts` filter; Threat IPs' `ips` query gains `resource` and
`resource_blocked` (virtual WAF rows map to their Front Door profile with blocked > 0) and the
view says "Showing K of N addresses". Tests: `splunk/ui/test/ui.test.mjs` (model, links,
option) and `test/browser/assets.spec.cjs` (light and dark at 1280-1920 and 125%, row
alignment, 3:1 cell contrast, CVD screenshots, a one-line legend at 1440 and its keyboard
disclosure, the column window filling the width without overlap and growing with it (and on a
resize), the Table's sticky column and reachable last column, keyboard, Table equals chart,
Investigate and Threat IPs click-through, an XSS fixture, forced colours, a targeted run).

### 27.11 Review fixes (2026-12-19)

An adversarial review of the first build found no parity or workers break; these were fixed in
both engines with vectors: the Threat IPs resource filter missed addresses whose resource list
was cut at 16 (`ip_rows`); REDUCE's rule-label drops were never reported and `rules_over`
depended on arrival order (dropped hits, `rid_rules["\x00"]`); a folded row's cell recomputed
its tier from merged sums (other could go negative, and `(more):waf` depended on key order);
the streaming `Correlator` gave `origin_rid2` to a front row that an App Service patch had
re-joined; `resources_over` counted events, not keys; `ips_blocked` missed thin-only blocks;
Investigate's host filter could hide sessions on a fifth host (`hosts_more`). On the many-resources
review fixture the "other" and row-level Threat IPs links now match 728 of 737 address cells
(269 missed before); the 9 left are WAF detection-only cells on a virtual "WAF on" row, whose
link is "addresses blocked on the profile" (the row's `ips_blocked`), so they are out by
definition, and the cell's own "Threat IPs row" action still opens the address. The browser
spec's dropped-focus step presses Home first: after a reset the first key only enters the grid.


## 28. Splunk context: ES notables, ES threat intel (`ip_intel`) and the risk index per observed IP (`context.py`, `context_spl.py`)

Inside Splunk Web the app can look up, for the addresses a run lists in Threat IPs, what
Enterprise Security already knows about them: notables that mention them, the risk index, ES
threat matches and the `ip_intel` threat-intelligence lookup. **Only `ip_intel` ever changes a
verdict**, and only through `cfg.threat_ips` of the one detect run (WEB-031); notables, risk and
`threat_activity` are context that is shown and never scored. The feature is off by default,
needs no ES app dependency, and works the same from Python (`--context-input`) and the browser
(the live fetch in the engine worker), byte for byte.

### 28.1 Decisions

| # | Decision | Why |
|---|---|---|
| X1 | TI is fed by a **pre-pass** before ingest, never by re-scoring afterwards | `threat` is set per request in MAP: a feed after the fact would disagree with the verdicts |
| X2 | **Splunk does the exact join, the engine matches ranges** | with `match_type = CIDR(ip)` bare rows stop matching in Splunk (prototype P1); ranges can cover millions of addresses |
| X3 | The feed is **run-scoped, detect-only and guarded** | never fed to baselines or saved state; guard below |
| X4 | Notables, risk and `threat_activity` are **display-only** | they depend on wall-clock time and on ES workflow state |
| X5 | The post-pass **scope** is the `report.ips.rows` that are canonical, global (unless `include_private`) and outside the AFD backend, trusted proxies and APIM VIPs, ordered by (anomalous, max_risk, requests, ip), at most `max_ips` (2,500; IPv6 at most 250) | deterministic and bounded |
| X6 | Two layers: a raw, versioned **`ctx_input` v1** and a pure **`build`** | parity without ES; the CLI reads the file the page exports |
| X7 | Use the `notable` macro when its resolved first segment is `index=notable`, else raw; status is never guessed | prototype P2, critique C1 |
| X8 | "Open" means the last `status_end` is false | P10 |
| X9 | Rule exclusions and TI-derived tagging happen in the engine, never in SPL; ASCII case-fold | injection surface |
| X10 | Capability probes decide; searches run only in the `webprint` namespace | no ES dependency, no namespace switch |
| X11 | Off by default; TI defaults to `feed` once turned on | pre-pass cost |
| X12 | No silent cap: every cap has a counter and a UI note; missing or cut data never reads as 0 | |
| X13 | **No owner names are stored** anywhere: the fetcher maps owners to `unassigned`, `you` or `assigned` | privacy |
| X14 | No free link templates: the Incident Review link is built in code | link injection |

### 28.2 Pipeline

1. **Probes** (cached 10 minutes, "Check now"): P1 `apps/local/SplunkEnterpriseSecuritySuite`
   (ES present and version); P2 the `notable` macro chain, at most 3 zero-argument macros deep
   (names and `acl` only, definition text is matched and dropped; on 403 a **POST**
   `search/parser`: a readable macro gives plan `single`, one that "cannot be found" gives `raw`);
   P3 `data/transforms/lookups/ip_intel` (`match_type`, `time_field`, `max_matches`, `filter`,
   `fields_list`, `acl`); P4 `eventcount` of `notable`, `risk`, `threat_activity` (unreadable
   indexes are omitted); P5 `inputlookup ip_intel max=1`; P6 `tstats min(_time)` retention; P7
   (variant C only) the bare-row count `inputlookup ip_intel where NOT ip="*/*" NOT ip="*-*"
   max=<CTX_TI_UNION_MAX + 1>`.
2. **Variant.** A2 (`lookup` + `mvexpand` + a second `lookup` on `ip, threat_key`) only when
   the definition has no `match_type`, `time_field` or `filter` and `max_matches` is unset or
   ≥ 2; otherwise C (the `inputlookup append=true` union, one `json_object` per feed row).
3. **[1a] range pull** (CIDR, dash and IPv6 rows, separate caps, CIDR first), **[1b] pre-pass**
   over webprint's own web data (`webprint_ctx_web_ips`: client, socket and X-Forwarded-For
   addresses, XFF text capped at `parser.MAX_XFF`) with per-priority caps (client/socket hits
   20,000, XFF-only 2,000, extras 2,000, guard rows 50,000), in sequence, 120 s each, on the
   page's shared job semaphore (2 slots, shared with the IR slices).
4. **[1c] `threat_list`**: the guarded entries are appended to the detect run's
   `cfg.threat_ips` (static list first, duplicates skipped); the feed's sha256 is recorded.
5. Ingest, MAP … analyst, as before; `report.context` and each row's `ctx` are attached.
6. **Post-pass** after the run is shown: notables (chunks of 250 IPv4 plus one IPv6 search),
   risk, `threat_activity` (default off) and, in `ti_mode = display`, one TI lookup job for the
   whole scope. A generation counter per run discards a stale result; the context is rebuilt in
   place (`ctxChanged`), nothing else in the report changes.

### 28.3 The guard and the feed

`threat_list(ctx_input, static)` keeps an entry only when it is a canonical address or CIDR,
global (fixed `CTX_NON_GLOBAL` table in both engines, never `is_global`), at least /16 (IPv4)
or /32 (IPv6), not disabled, not expired (`ti_max_age_days`), at least `ti_min_weight`, an exact
pre-pass hit whose matched `ip` equals the address (never trust a lookup-returned row), and —
for ranges — passes the **blast-radius guard**: one range may not cover more than `max(256, 1 %)`
of the window's distinct addresses, all ranges together not ≥ 500 and > 5 %, and a cut guard
row list feeds no range at all. The 50,000 guard rows are `wp_pri 3` rows only (the exact hits
in the ranges' buckets are added on top), and a cut hit priority also marks the guard cut; job
results are read in pages of 50,000 (the results endpoint's `maxresultrows`), so the 50,001st
guard row, the cut sentinel, always arrives. Dash rows expand to at most 64 CIDRs. XFF-only hits are fed only
when `ti_xff` is on and the hop is trusted; `attribution` in the panel says which.

### 28.4 SPL safety

Every search text comes from `context_spl.py` / `ingest/context_spl.js` (byte-equal builders,
`ir.vectors()["context"]`). Only strictly validated addresses (`ctx_address`), /16 buckets,
field names (`^[A-Za-z_][A-Za-z0-9_]{0,63}$`, not `wp_*`) and integers are interpolated;
anything else, or a search over 131,072 bytes, raises. Rule names, notable titles, TI
descriptions and owners come back as data and are sanitised (code-point caps, bidi and
control characters stripped) before display; they are never instructions. All context searches
are jobs (`exec_mode=normal`, `ttl=300`, `auto_cancel=300`), never export: export hides failures
(P5). Job messages are classified: failures map to `no_macro` (retry raw once), `no_lookup`,
`no_access`, `session_expired`; an ERROR or a non-benign WARN on a done job makes the source
`partial` (`warnings`); a warning naming `incident_review` sets `status_unknown`; a job
`earliestTime` or P6 retention later than requested gives `lookback_clamped` with the effective
earliest.

### 28.5 `ctx_input` v1 and `report.context`

`ctx_input` (`format = "webprint.ctx_input"`, `version = 1`, at most 64 MB, row caps per list)
holds the settings, ES presence and version, window and fetch window, target, `scope_ips` (must
equal the report's scope, or `build` refuses it), and per source a status envelope (`ok`,
`partial` with reasons, `not_available` / `error` with a reason, `off`) and its rows. Owners are
already classes. `validate_input` rebuilds an input from the keys of design ctx 6.6 only: unknown
keys (where a name could hide) are dropped and never exported again, rows must be objects,
`true`/`false` flags must be booleans, nested values in row fields are dropped, integral
floats read as ints (as `JSON.parse` gives them to the JS engine) and `NaN`/`Infinity` are
refused, so both engines read a hand-edited file alike. Addresses still cut after the chunk
split-retry are listed in `failed_ips` (partial `truncated`), never "looked up, 0".
`build(report, ctx_input, cfg)` is pure (no clock): `report.context` (sources,
coverage, totals as *pairs*, gap list, closed-but-malicious list, rule roll-up, notes) and each
scoped row's `ctx` (`nb`, `open`, `prior`, `risk`, `tm`, `ti`, `near`, `shared`). A source that
is not available gives `null` fields — never 0 — and the CLI and UI show a dash with the reason.

### 28.6 Python

* `python -m webprint.context build|threat-list|check|spl` (build a report's context, print the
  feed, validate an input, print the searches of an input's settings and scope).
* `webprint detect --context-input FILE` and `python -m webprint.ir run --context-input FILE`;
  a bad input exits 64. The feed applies to that detect run only; `--learn` with
  `--context-input` is refused (exit 64; `ir.run(learn=True, context_input=…)` raises), as the
  JS engine refuses a learning run with Splunk context: the feed would reach the learned
  profiles and vectors.
* The Threat IPs CLI table has an `ES …` cell; an unavailable source shows `-`.
* `ir.macros()` adds `webprint_ctx_web_ips` and `webprint_ctx_extra_ips` (webprint's own data
  only, `export = none`).

### 28.7 Settings (per Splunk user, never in `Config`)

`enabled` (false), `ti_mode` (`feed` | `display` | `off`), `notables`, `risk`,
`threat_activity` (false), `lookback_days` (90), `notable_fields`, `risk_fields`,
`exclude_rules` (`webprint*`), `ti_derived_rules`, `notable_mode` (`auto` | `macro` | `raw`),
`max_ips` (2,500), `chunk` (250), `concurrency` (2), `cache_ttl_s` (900, no cache for a window
ending in the last hour), `include_private`, `ti_min_prefix_v4` (16), `ti_min_prefix_v6` (32),
`ti_min_weight` (1), `ti_max_age_days` (0), `ti_guard`, `ti_xff`, `targeted`. Removed keys
(`owners`, `ir_link`, `namespace`) give a warning. The browser stores them in OPFS
(`settings/splunk_context.json`); saving bumps every run's generation.

### 28.8 Docker gates (design 14.3; `splunk/docker/ctx_e2e.*`, `RESULTS.md`)

The docker estate has no ES; `splunk/docker/webprint_es_stub/` stands in (indexes, `ip_intel`
KV with `CIDR(ip)`, a `notable` macro that starts with `get_notable_index`). Results on Splunk
10.6.2.5:

* hits inserted after 200,000 bulk rows are all read (`inputlookup | stats count` = the KV
  count, `max_rows_per_query` 50,000); variant C and A2 find the same exact listings;
* non-stash notables (`src=a` unquoted, `src="b,c"`) flip the TERM canary to `noterm`, and are
  then counted;
* IPv6 end to end (three spellings, risk, the v6 TI single); `mvmap` over runtime-null fields
  and with a cross-field reference, and `max()` over `json_object` text, behave as designed;
* both `get_notable_index` forms (`index=notable` → `prefix_pipe`, `search index=notable` →
  `prefix_search`) give rows equal to the unprefixed macro search, with scanCount 157 against
  61,540;
* `wp_plain` (no imported roles) gets every source `not_available` with its reason; `wp_time`
  (`srchTimeWin` 30 days) gets `lookback_clamped`; a WARN stub gives `partial` and an
  `incident_review` warning `status_unknown`;
* Python `ir.run(context_input=…)` = JS `runIr({contextInput})` = the page, canonical bytes.

Three things the gates changed (both engines, vectors regenerated):

1. `stats` takes an eval expression only inside `eval(...)`, which the bundle may not contain;
   `sum(if(...))` is a field name and gave null counts. The 0/1 flags are now `eval` fields
   first (`wp_np`, `wp_ni`, `wp_na`, `wp_no`, `wp_nu`, `wp_rs`, `wp_rd`).
2. P7 now uses the pre-pass's own filter (`NOT ip="*/*" NOT ip="*-*"`): with the design's
   `NOT ip="*/*"` every feed with a dash row read as `read_truncated`.
3. `CTX_TI_UNION_MAX` is 250,000, not 2,000,000: the variant C pre-pass costs about 50 % of the
   IR web search at 200,000 bare rows and 108 % at 1,000,000 (gate 60 %). Above the cap P7
   refuses C (`too_large`); A2 definitions are unaffected. At the cap (250,000 bare rows) the
   pre-pass took 10.72-11.52 s against 19.38-20.74 s for the IR web search (54-58 %), and with 1,001,000 bare
   rows P7 counted 250,001 and C was refused.

With every gate passing, the SPL text is frozen: it is the `context` group of
`tests/fixtures/ir/vectors.json` (both engines byte-equal, `test_spl_vectors_are_current`,
`context_spl.test.mjs`) and the generated `webprint_ctx_*` macros in `default/macros.conf`.

The context build missed its budget (design: 50 ms for 2,500 addresses × 20,000 hits). The
guard tested every window address against every range three times per build; the JS engine now
parses each address once and finds an IPv4 range's matches by binary search over the sorted
guard rows (same list, same order). On the e2e input (661 scope addresses, 14,165 guard rows,
2,788 ranges) a build takes 193 ms (was 1,082 ms); with 20,000 notable and 20,000 risk rows
581 ms. The rest is address parsing and sanitising; it runs once per run, after the analysis.

`search/parser` is POST-only on 10.6 (GET is 405), and its text is already expanded, so the 403
fallback can tell a readable macro from a missing one but never the prefix form.

### 28.9 The Assets marks and the notables table (UI, 2026-12-19)

The Assets view shows the context as optional marks on its address columns (design ctx 11.6;
`splunk/DESIGN.md` 26.2): the `ctxAssetMarks` view query (`assetMarksOf` in
`ui/model/context.js`) marks an address with ● (an open ES notable), ○ (notables, none open,
or "open status unknown" when the report has no notable status: raw mode or status not known)
and `TI` (a threat intel hit, "scored" only when the entry fed WEB-031), adds the ES risk score
to the words when it is above 0, and counts a campaign column's members with an open notable
("K0015 ×40 · 3●"). The toggle exists only when the report carries `report.context`; it
defaults on when at most 30 % of the visible address columns would be marked, and the choice
is kept in `#assets?es=1|0` (written back on every tab switch to Assets). Marks use the `--accent` token, never the outcome red, and fixed
glyphs only (no Splunk string reaches a chart label); cells keep their outcome colours; in a
cell the ES glyph takes the third slot (CISA > SAB > ES) from 22 px. The Table view puts the
mark in the address header (with its words for screen readers) and ends each cell's accessible
name with ", open ES notable, ES risk 140, threat intel 80 (scored)"; the pinned detail adds the
compact line (without its "ES context:" prefix, under the "Splunk context" key; a risk under
0.5 reads "<1" there too). No context, an address out of scope, a failed lookup or no access show nothing,
never 0. Forced colours draw the marks in `CanvasText`. Screenshot 27 (docker e2e, the app
inside Splunk Web) shows them.

The Investigate panel's notables table no longer cuts its Links column ("Inciden…" in
screenshot 24): headers wrap, the date wraps before the time, "Before / in / after" stays on one
line, and the links read "Review" and "Copy id" with full accessible names ("Open in Incident
Review (a new tab)", "Copy id (the notable's event id)"; a disabled Review says "Incident Review:
unavailable …" in visually hidden text). `context.spec.cjs` asserts that no column is cut and no
cell clips its text from 1,100 to 1,920 px. Report output is unchanged.

The live ES checks of design 14.4 (the real `notable` and `get_notable_index` definitions, the
real `ip_intel` attributes, TI-derived rule names, the ES 8 `event_id` parameter, Splunk Cloud
quotas) need an ES 7 and an ES 8 site and are **not done**.

## 29. IP allow-list (`allowlist.py`)

Addresses the user trusts (a contracted scanner, a partner NAT, a monitoring service), as exact
IPs or CIDRs, IPv4 and IPv6, each with a reason and an optional expiry. In the UI the feature is
the **IP allow-list**; "whitelist" is only an import alias and a search word. An allow-listed
address is **still analysed and shown**, marked "Allow-listed". Its findings are left out of
the verdict totals, the Threat IPs ranking and the alerts (the CLI exit code). An allow-listed
address that hits a CISA indicator, threat intelligence or a full kill chain is **never hidden**:
it is a conflict.

### 29.1 Three levels

| Mechanism | Effect |
|---|---|
| `allow_cidrs` (`--allow-cidr`, `--allow-file`) | **not analysed**: the requests never form an `ip:`/`net:` entity (monitors, probes) |
| `known_scanners` (`--known-scanner`) | analysed, the **score is capped** at 2 during analysis (`suppressed: "known scanner"`) |
| IP allow-list (`--allowlist`) | analysed, **scores and verdicts kept**, findings hidden from verdicts, rankings and alerts, with a reason and an expiry; conflicts always shown |

The three are independent; none changes another. `webprint allowlist check --config` warns when
an entry lies inside `allow_cidrs` (`in_allow_cidrs`: it has no effect) or overlaps
`known_scanners` (`known_scanner_overlap`).

### 29.2 Decisions

* **Not a `Config` field.** `Config.to_dict()`, state.json, the aggs header, baselines and every
  default byte are unchanged.
* **A post-analysis report pass**, `apply(report, entries, threat_ips)`, after `analyse_all` and
  after `context.attach`, in Python and JS (`engine/allowlist.js`). It is pure, deterministic and
  idempotent, never touches MAP, IR, SPL or baselines, and can be re-applied to an open run.
* **Opt-in.** With no list or an empty one, `apply` removes every mark and `report.allowlist`,
  and `ipstats.finish` runs exactly as before: the demo canonical sha256s are unchanged.
* **Scores and verdicts are kept.** Suppression only excludes items from aggregates, rankings,
  alerts and default lists; nothing enters an analyst prompt.
* **Conflict wins** (29.5).
* **Expiry against the run window end** (`report.window.end`), never the clock: re-opening an old
  report gives the same result. An entry is active when `expires >= window end` (a date means
  23:59:59 UTC that day). With no window every entry is active.
* **Address provenance.** Rows and anomalies are keyed by `best_ip` (parser.py): the socket IP,
  else a trusted forwarded address, never an `xff_spoof` one. A forged X-Forwarded-For cannot
  claim an allow-listed address, so matching must never be "fixed" to use the raw header.

### 29.3 Entries, formats and limits

An entry is `{net, reason, expires, added}`: `net` canonical with no host bits (a bare IP is
/32 or /128; `display` drops that suffix), `reason` cleaned (`context.clean`, at most 200 code
points), `expires` `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ` (years 2000-2999, strict regex and
days-from-civil in both engines), `added` informational. Items use the targeting grammar
(`target._parse_one`) with `MIN_PREFIX` /16 and /48 as the hard limit (`too_broad`), a `broad`
warning below /24 and /64, `mapped` for IPv4-mapped IPv6 and `host_bits` ("did you mean …?").
The canonical list is sorted by (version, address, prefix), one entry per net. The digest is the
sha256 of `net TAB expires TAB reason` lines (`added` left out).

| Format | Grammar | Export |
|---|---|---|
| CSV (`.csv`) | a header with `ip`/`cidr`/`address`/`net` (ASCII case-insensitive, any order), optional `reason`, `expires`, `added`; RFC 4180 quotes on one line; one `'` of a run of `'` before `= + - @ TAB CR` stripped | `ip,reason,expires`, CRLF, every cell through `csv_cell` (`report.js` `csvCell`, plus one more `'` before a cell that already is `'`s and a formula character) |
| Text (`.txt`, or anything else) | `ITEM [expires=DATE] [# reason]`; `#` at the start of a line is a comment; ASCII whitespace separates | a `# webprint IP allow-list v1 — N entries — sha256 …` header, LF |
| JSON (`.json`, or text starting with `{`) | `{"version": 1, "entries": [{"ip", "reason", "expires", "added"}]}`; `generator` and `digest` ignored (a digest mismatch warns) | `json.dumps(indent=1, sort_keys=True, ensure_ascii=False)` + LF |

A `.txt` file whose first line is a CSV header is read as CSV. The round trip is exact, a reason
that itself starts with apostrophes and a formula character included (`'=x` exports as `''=x`
and re-imports as `'=x`).

Limits (both engines; whole-file errors leave no entries): 1 MiB (`too_large`), strict UTF-8
with one BOM removed (`encoding`), 20,000 lines (`too_many_lines`), 1,024 bytes per line
(`too_long`, that line), 10,000 entries after a merge (`too_many`), 200 errors and 200 warnings
listed (`errors_more`, `warnings_more`). Lines split on LF only, one trailing CR stripped. JSON
is checked for nesting deeper than 3 levels before parsing (`json`), every number is read as a
double as `JSON.parse` reads it (Python `parse_int=float`: no 4,300-digit integer limit, so a
5,000-digit number is the same unknown key or `field_type` in both engines), `NaN`/`Infinity` are
refused, `version` must be the number 1 (not `true`), duplicate keys keep the last value (as
`JSON.parse`), and `__proto__`, `constructor` or `prototype` refuse the file (top level) or the
entry (`forbidden_key`). The JS engine reads parsed JSON with own-property checks only and builds
fresh objects. Error records are `{line, item, code, message}` (JSON entries add `where`); `item`
is the input cleaned to 64 code points and is shown only in the import preview or the CLI.

`merge(current, incoming, "merge"|"replace")` returns the list and its diff (`added`, `changed`
with before and after, `removed`, `unchanged`); the incoming reason and expiry win, and `added`
keeps the current date unless the incoming one is set.

### 29.4 What is marked

Longest-prefix match over the active entries: `ips.rows[]` by address, `anomalies[]` of kind
`ip` by address (`ip:a|ua` included), of kind `net` when an entry covers the whole net. Key,
user and origin anomalies are never marked. Detail results are not marked (the UI derives a
detail row's mark from its address). Marks are small: `{"net", "conflict": [...]}` on rows and
anomalies; campaigns get `{"ips": n, "conflict": bool}` and are **never hidden** (their
anomaly and member lists are samples, so "every member allow-listed" cannot be known).

### 29.5 Conflicts

For a marked address, `conflict` is the sorted list of: `cisa` (the row's `cisa`, or a
`cisa` on one of its anomalies, authorized hits included; `report.cisa` is never filtered),
`kill_chain` (`row.full_chain`), `splunk_ti` (`row.ctx.ti.hit`, `row.ctx.tm > 0`, or
`report.context.ips[addr]` with `ti` or `activity`) and `threat_intel` (a WEB-031
`threat_intel_ip` signal, or the address in the run's **effective** threat list: static
`threat_ips` plus the Splunk feed, passed as `apply(..., threat_ips=…)` and recorded as
`report.allowlist.ti_list_digest`). Re-applying without a threat list (an imported report)
keeps the `threat_intel` conflicts already on the marks. A net anomaly also takes the conflicts
of the rows inside its net.

**Suppressed** is a marked row with anomalies and no conflict, or a marked anomaly with no
conflict. A marked row without anomalies keeps its badge and is never moved or hidden.

| Surface | Suppressed | Conflict |
|---|---|---|
| `analysis` (risk, verdict, factors), `rows[].verdict`, `max_risk` | unchanged | unchanged |
| CLI exit code (`_exit_for`) | skipped, like `suppressed` | counts |
| CLI printout | an "Allow-listed (N, hidden from verdicts):" section after "Suppressed:" (an anomaly both suppressed and allow-listed prints once, in "Suppressed:") | printed with the anomalies, tagged `[allow-listed: conflict …]` |
| `ips.rows` order | after every unsuppressed row | ranked as before |
| `ips.totals` verdict counts, `new_malicious`, `malicious_blocked`, medians, `series.malicious`, `compare.*.malicious`, `geo`, `resources.*.malicious_ips` | excluded | included |
| `ips.attack_types`, `ips.assets` | the row left out | included |
| `ips.totals` traffic counts, `report.assets`, `report.classify`, `report.cisa`, `report.context` | unchanged | unchanged |

**High fidelity reuses these rules** (section 30): its `listed` family reads threat
intelligence through `allowlist.intel_reasons`, the same function as the `threat_intel` and
`splunk_ti` conflicts, so the two features cannot disagree. Suppressed rows are hidden from the
High-fidelity list as from the ranking, conflicts are shown with their mark, and no allow-listed
address is ever written to the block-list export.

### 29.6 Report keys (additive; none exists without a list)

`report.allowlist` = `{version, digest, entries, active, expired, evaluated_at, expired_hits,
matched: {ips, anomalies, campaigns}, suppressed: {ips, anomalies}, hits: [{net, reason,
expires, ips, anomalies}], conflicts: [{ip, net, reason, why}] (address order, at most 500),
conflicts_more, ti_list_digest}`, plus `ips.rows[].allowlist`, `anomalies[].allowlist`,
`campaigns[].allowlist` and `ips.totals.allowlisted`. `IPS_VERSION` is not bumped: the presence
of `report.allowlist` gates the new keys, and `ipstats.finish` computes its suppressed set only
when it is there (empty set: the code path and the output are the same as before).

`finalize(report, threat_ips=None)` recomputes conflicts, suppression, the campaign marks, the
counts and `ipstats.finish` from the marks already on the report; it is called by `apply` and
after any later context attach. Run order: `analyse_all`, `context.attach`, `allowlist.apply`.

### 29.7 Command line

* `webprint detect … --allowlist FILE` (repeatable, merged in order; any error exits 64 with
  `FILE:LINE: code: message` lines) and `webprint watch --allowlist FILE` (applied to each report
  against its own window end, before it is written or counted). `--help` of `--allowlist`,
  `--allow-cidr` and `--allow-file` names the other.
* `python -m webprint.ir run --allowlist FILE` and `ir.run(allowlist=entries)`, the parity entry
  point (`parity_dump.mjs --allowlist`, `runIr({allowlist})`).
* `webprint allowlist check FILE… [--format] [--config CONFIG.json] [--window-end ISO] [--json]`,
  `export FILE… --to csv|txt|json [--out] [--mode merge|replace]`, `apply --report IN.json
  --allowlist FILE… --out OUT.json` (no list strips the marks), `diff OLD NEW [--mode] [--json]`.
  Exit 0, or 64 on errors.

### 29.8 Tests and parity

`tests/test_allowlist.py` (formats, every error code, limits, expiry grammar, formula round trip,
merge, apply/finalize semantics on a hand-built report, the demo report's default bytes, the CLI).
`ir.vectors()["allowlist"]` (parse cases, CSV cells, expiry epochs, export bytes, merge diffs,
apply and finalize of hand-built reports) is checked by `splunk/ui/test/allowlist.test.mjs`,
which also checks the prototype-pollution cases and the limits. `test_js_parity.py`
`test_demo_allowlist_identical` and `test_targeted_allowlist_identical` run the demo with
`tests/fixtures/allowlist/demo.csv` (the pentest known scanner and the synthetic scanner
suppressed, the ARTEX attacker a conflict, `MONITOR_NET` matching nothing, one entry expired the
day before the window end) through both engines, byte-identical.

---

## 30. Reaction to failures, AI fidelity and High-fidelity Threat IPs (`react.py`, `aifid.py`, `hifi.py`)

Three additions, built on 2026-12-31 without a version bump (the package stays 0.1.5):

* **Reaction to failures**: how a session reacts when something fails. The pause after errors
  and blocks, retries rewritten in meaning after a WAF block, and requests that follow a
  request-shape error. Together they can raise *AI assistance suspected* from low to medium,
  and on their own (adaptive automation at medium or above, no corroborator) they give it at
  low, marked "behaviour only". They are observed behaviour, never proof, and the medium cap
  stays.
* **AI fidelity**: a per-address reason list. It shows which of those signals fired and with
  which values, which did not or were contradicted, which data was missing, the ceiling and
  what would raise it.
* **High fidelity**: a Threat IPs preset and export. It keeps the addresses with at least two
  independent strong evidence families, and each row says why it qualifies.

The rules of 13.14 hold, except that behaviour alone now supports *AI assistance suspected* at
low (30.5; the 13.14 corroborator rule still holds for medium). The execution assessment never
changes a score, verdict, attack tier, ranking or campaign. User agents, AI-like wording and
prompt text are claims and never read as evidence. `interactive` and `ai_suspected` are capped
at medium. AI tooling recorded needs host telemetry. Unknown is shown with its reason, and telemetry completeness
caps confidence. High fidelity is a view and a file: it changes nothing in the report.

### 30.1 What the logs can show

| Need | In the logs | Consequence |
|---|---|---|
| Timestamp resolution | AFD, WAF, APIM and App Service `time` have 100 ns digits; `XAcc` already records `res: ms \| 1s` | 1-second data, or a session with more than 30 % whole-second reaction pairs, gives `missing: coarse_ts` for the pause |
| Duration of the failing request | AFD `timeTaken` (s), App Service `TimeTaken` and APIM `TotalTime` (ms), parsed to `latency_ms` | The pause is measured from the failing request's end (`ts + latency`), else from its start (`no_latency`). Pairs whose latencies exceed `react_lat_ambig_s` (0.5 s) are ambiguous, since whether `time` is a start or an end is [unverified]; above 30 % the pause is `missing: latency_ambiguous` |
| WAF detail | rule set, group, rule id, action, mode | A rule-id shift within a group is seen without any payload |
| Query values | redacted at parse time | Only two 32-bit hashes of character-class strings survive (30.2) |
| Response body (the 400's message) | never logged | "Tried the parameter the 400 named" is approximated by a parameter-name superset change on the same route after a request-shape error |
| POST body field names | redacted | `missing: body_only` |
| Input redacted before ingestion (sink files) | no values | `pshape = penc = 0`, `parse_stats.f_q_preredacted`; rephrase `missing: pre_redacted` unless the WAF rule shift alone qualifies |

### 30.2 Pre-redaction payload shape (`route.payload_shape`, `route.js` `payloadShape3`)

The parser calls `payload_shape(path, rawq)` in `_web` and `_waf` while the raw query still
exists. WAF rows carry the result in `WafHit`, `correlate` copies it onto `waf_only` requests,
and `WebRequest` gains `pshape` and `penc` as its last two fields.

* **pshape**: each value is decoded with the existing `_decoded` chain, lower-cased in ASCII,
  with SQL comments collapsed. Each character is mapped to a class (`a`, `9`, `_`, punctuation
  as itself, `u`), runs are collapsed, and the result is hashed with the parameter names
  (`hash32_raw`, uncached).
* **penc**: the same class map over the *undecoded* query, with `%` and `+` kept as punctuation
  (review R1). Re-encoding, re-ordering and case changes change `penc` but not `pshape`; a
  value-only change in the same classes changes neither (counted `identical`, the conservative
  side).
* **Opaque tokens** (review F1): a whole value of at least 8 letters, digits and `-._~:` (a
  cache-buster, a nonce, a request id, a timestamp) is the single class `w`, and inside any
  value a run of letters and digits that mixes both is `w` too, in both forms (a percent
  escape never joins a run). Otherwise a random `cb=` parameter would make every request a
  new shape: a payload list replayed with a fresh nonce would count `rephrased` instead of
  `replayed`, and identical retries would enter the pause pool. The payload's punctuation and
  whitespace, which a rephrasing changes, are kept. Vectors: `rvectors` `fuzzer_replay_cachebuster`
  (with and without pauses after blocks: `contra: replay`) and the token `shape_cases`.
* A query already redacted upstream (the `webprintquerydigest` marker, or every value empty or
  exactly the `PAYLOAD_EXEMPLAR` fixed point of `redact_query`) gives `(0, 0)` and counts
  `f_q_preredacted` (R2). Zero shapes count `noshape`, never `identical`, `repeated` or
  `replayed`.
* Neither engine hashes raw text, and nothing raw enters a memoised function except the bounded
  shape memo (4 096 entries, queries of at most 512 code points). Only the two integers are
  kept. They live in `xm` and in memory, never in the report, and never reach the LLM analyst.

### 30.3 Measurement (`xmetrics.XAcc`, `RAcc`)

`RAcc` is allocated on a session's first failure. It is fixed in size: two pools with 10-bin
histograms and Welford triples, the first 32 samples (display only), a backoff tracker, a
32-entry shape table (`array('I')` / `Uint32Array`, hash 0 remapped to 1), route and follow
rings of 8, and the counters. `XAcc.finish` writes the compact `xm["react"]` and `XM_VERSION`
goes to 2; a version-1 aggregate gives `missing: older_aggregate`. Histogram bins (s): `[0,.25)
[.25,.5) [.5,1) [1,2) [2,4) [4,7) [7,10] (10,20) [20,60) [60,inf)`. The band edges 1 s and 10 s
are bin edges, so decisions on the histogram are exact (R5).

* **T, pause after failures.** The `block` pool is WAF blocks plus 403s; the `error` pool is 404s,
  other 4xx and APIM key errors. Excluded triggers: 401 (NTLM answers in milliseconds, a Basic
  prompt is a person typing), failed logins, 429, 5xx and challenges (R9). A sample is the time
  from the failing request's end to the next request. Overlapping requests and identical retries
  (same host, route, method, query names, double-encoding flag and `pshape`: R3) are discarded
  and counted. Reactions to 2xx/3xx go into `ok_hist` for the contrast. The reaction matrix and
  `R_RETRY` are unchanged.
* **P, rephrased after a WAF block.** Only attack-to-attack pairs count: both requests carry a
  `payload:*` kind, or for WAF-only requests an attack rule group (R11). The next attack within
  120 s on the same route family is `identical` (same `penc`), `reencoded` (same `pshape`),
  `switched` (disjoint kinds or groups), `replayed` (shape seen on another route, or a rule set
  seen on another route), `repeated` (shape seen on this route) or `rephrased`. A shared group
  with a different rule-id set counts `rule_shift`.
* **F, followed an error.** A request-shape error is 400, 405, 411, 412, 415 or 422, or an APIM
  row with `error_source` in `react_apim_validation` [unverified names]. 404 is excluded. The
  next request on the same route with the same method *follows* when its names are a superset of
  the failing request's names plus 1–3 names new on the route (R12; the ring keeps a reference
  to the interned `query_keys` tuple). Requests after successes that add 4 or more new names
  count toward the **mining** contra (Arjun-like tools).

Memory (R14): the batch sessionizer keeps one open session per REDUCE partition, so `estimate`
charges `P x MEM.react` (4 400 B, measured 4 218 B) in `parts.fixed`, not per session. A
finished session keeps two packed uint32 words on the live columns (`rxl`, `rxh`); the full
block is kept only for reported anomalies. `runspill.js` `SPILL_VERSION` is 2.

### 30.4 Evaluation (`react.evaluate`, `engine/react.js`)

`evaluate` runs inside `xmetrics.metrics(agg, cfg)` and writes the derived block to
`features["react"]` (R4). It is pure and uses comparisons, integer sums, `+ - * /`, `sqrt` and
`round`.

**Scope (R8).** `origin:` and `net:` sessions are `not_assessed: shared_identity`, verified good
bots `not_assessed: good_bot`. A session with two browser UA families, or two JA4 values while
its main family is a browser, each with at least 10 % of its requests, is `missing:
multi_client` (NAT, CGNAT, a proxy). Sessions the execution axis cannot assess are
`not_assessed` with that reason.

**T.** It is evaluated on the `block` pool when that pool has `react_min_n` (6) samples, else on
both pools merged (R10). In order: `coarse_ts`, `concurrent`, `few_failures`,
`latency_ambiguous`, then the contras: `backoff`, `script` (bins 0..2 hold more than half),
`fixed` (CV below 0.15), `human` (bins 7..9 hold at least half, or CV above 0.9 with at least
30 % of samples in them). A contra in any pool with enough samples vetoes, except the error pool's
machine-speed answer to 404s when the block pool is evaluated: every scan tool, a planner's
included, walks through 404s at machine speed. Then the band: at least 60 % of samples in 1–10 s
with CV in [0.15, 0.9]. It **fires** only with the failure contrast, which needs pauses after
failures that are actually slower than after successes. Either: at least half of the reactions
to successes are under a second (`react_ok_fast_share`), **and** the failure median bin is above
the success median bin, **and** the successes' sub-second share exceeds the failures' by at least
`react_fast_gap` (0.3; integer form `fast*n - ffast*ok_n >= gap*ok_n*n`); or the failure median
bin is at least `react_contrast` (2) times the success median bin's upper edge. Otherwise the
state is `band` ("pauses after successes too", or `few_successes`). The gap check (review
residual R-a) keeps an outcome-blind ~1 s cadence from firing: the demo flood bot
`185.220.113.107` (`sleep uniform(0.5, 1.5)`) has 58 % of its reactions to successes and 40 % of
those to failures under a second, a gap of 0.18, so it stays `band`; the ARTEX sessions have
gaps of 0.56 and 0.69. Two more requirements (review F2) keep fast successes that have nothing
to do with failure handling from making a contrast: reactions to successes are counted only after
the session's first failure has been reacted to, so a fast 2xx crawl before an attack phase that
then sleeps alike after every request (blocked or not) does not count; and when at least
`react_slow_share` (0.2) of the reactions to successes take 1 s or more, the failures must also be
slower than those: over the bins, the pairs (failure, slow success) with the failure in a higher
bin minus those with it in a lower bin are at least `react_slow_delta` (0.5, in [-1, 1]; -1 turns
it off) times `n * slow`. A crawler that sleeps 1–3 s per page and fetches one to three
sub-resources right after each page (not after a blocked one) shows 25–50 % slow successes in the
same bins as its failures, so it stays `band`. Known limit: four or more fast follow-ups per page
(slow share under 0.2) pass this test. The ARTEX sessions keep firing (9 % and 17 % slow
successes, none of them before their first failure). `think` carries `median_s` (the median of the first 32 samples),
`median_lo_s` / `median_hi_s` (the histogram bin holding the median over all reactions) and
`fail_fast_share`.

**P.** `few_blocks`; `contra: replay` when replays are at least half of the shaped pairs;
`pre_redacted` / `no_payload` when 80 % or more of the pairs have no shape (then it fires on
`rule_shift >= 4` over 2 or more routes, basis `waf_rule_shift`). It fires on at least 4
rephrasings over 2 or more routes making up at least 40 % of the comparable pairs.

**F.** `contra: mining`; `no_shape_errors`; `body_only`. It fires on at least 2 follows making up
at least 30 % of the revisited errors.

**Family.** It fires on two of the three with no contra. `partial` (one fired, no contra) is
descriptive only. Since 0.1.7 the three slots are T, F and **P or S**: S, varied payload
structure (31.5), can fill the payload slot when P did not fire. P and S both read the
pre-redaction payload shape, so they are not independent and never count as two; the evidence
letters read `S` in that case (for example `T+S`, with "payload adapts: varied structure (S) in
place of rephrasing after blocks (P)"). S's contras (`sweep`, `template`, `random`) only keep S
out of the slot and never veto the family; "any contra vetoes" stays for T, P and F. In `classify.execution`, an `interactive` or `mixed` behaviour primary turns
the family into `contra: interactive`.

### 30.5 The ladder (`classify.execution`)

The corroborators are unchanged: `intel` (an attributed, non-shared, non-claimed CISA address),
`campaign` (host tooling), `analyst` and `ja4`. With `k` corroborators, adaptive at medium or
above on observed evidence and no interactive or mixed veto, and `rf` the family fired
(`ai_reaction_mode = "raise"`, the default). `rf` counts the payload slot once, whether P or
S filled it (30.4, 31.5); the rows below are unchanged by S:

| case | result |
|---|---|
| k = 0, rf false | no `ai_suspected` |
| k = 0, rf true | **low**, "behaviour only" (`react.effect = "behaviour_only"`, score 0, evidence `{"k": "reaction"}` only) |
| k = 1, rf false | low |
| k = 1, rf true | **medium** (`react.effect = "raised"`) |
| k >= 2 | medium (`rf` listed as more evidence) |

The row k = 0, rf true is a user decision of 2026-12-31. It supersedes the first design ("no
`ai_suspected` without an external corroborator") and the 13.14 rule for low: behaviour alone
supports only **low**, fixed by the rule-table constant `react_alone_max` ("low", not a
setting), and medium still needs an external corroborator. Adaptive automation below medium, or
an interactive or mixed primary (the family is then `contra: interactive`), gives no label.

The result is then capped by `max_confidence["ai_suspected"]` (medium; R6, applied in both
engines) and by telemetry completeness (`effect = "capped"` when that stops a raise). The
reaction is never a corroborator and never counted in k (R7). The `because` line reads
"failure-conditioned reaction pattern: {signals}; observed behaviour, not proof" for a raise and
"failure-conditioned reaction pattern: {signals}; behaviour only, observed, not proof"
(`react_alone_text`) for the behaviour-only low; the evidence item is `{"k": "reaction", "v":
"T+P+F"}` (letters only). The caveat keeps "a careful human or a well-built tool".

Campaigns (`rollup.campaign`, both engines): the member dicts carry the packed reaction word
(`rx`; `rxl` / `rxh` in JS). Of the `sus` members with `ai = s`, `bo` are behaviour only; the
campaign `ai_suspected` is medium only when `sus - bo >= 2` (two corroborated members), else low,
and when `bo > 0` its `because` adds "{bo} of them behaviour only (no external corroborator)".
Before this (review F1) two behaviour-only sessions, even from one address, made a medium
campaign label with no external evidence. Vectors: `behaviour-only members stay low`, `one
corroborated and one behaviour-only member` (low), `two corroborated and one behaviour-only
member` (medium).

Modes (`ai_reaction_mode`, `--ai-reaction-mode`): `raise` (the table above), `strict` (the first
0.1.6 behaviour: k = 0 gives no label whether or not the family fired) and `off` (the
measurements and the evidence are kept and have no effect on labels). `RULES_VERSION` is 3
(`table()` exports `react_alone_text` and `react_alone_max`); `CLASSIFY_VERSION` stays 2.
0.1.7 moves `RULES_VERSION` to 4 for the two S rule items (`a_payload_var`, `a_x_template`,
31.5); the ladder itself does not change.

The LLM analyst never sees the block: prompt building drops `features["react"]`, drops the
reaction evidence item and replaces the reaction line in `because` and `statement` with
"behavioural reaction evidence (details withheld)". The confidence word reaches the prompt;
"behaviour only" does not. `llm_clamp` adds its `llm_note` (the wording rule for the analyst's
text) also when the AI state is `suspected` and the label is behaviour only, as it does for
`unconfirmed`.

### 30.6 Per-address results (`ips.rows[].classify.react`, IPS v5)

`ipstats.build` reads the packed words from the lives and `rollup.address` folds them in
`(start, entity)` order into `{sessions, not_assessed, family, partial, fired {think, rephrase,
follow}, contra {...}, best {sid, think_median_s, think_n, rephrased, follows}, missing (at most 8
codes), raised, behaviour_only}`. `IPS_VERSION` is 5. `report.classify.counts.react` counts the same over all
sessions.

**AI fidelity** (`aifid.reasons(report, ip)`, `engine/aifid.js`): the state (`unconfirmed`,
`suspected`, `confirmed`) and confidence, the ceiling (medium from web logs; high only through
host tooling), `fired`, `not_fired`, `contra` and `missing` with fixed text templates (counts,
seconds and shares only; no address and nothing derived from a value), the corroborators present
and absent, the `adaptive` precondition, `raised`, `effect` (`raised`, `capped`,
`behaviour_only` or `none`), the next step and the note "observed client behaviour; not proof of
AI involvement". For a behaviour-only low the next step is "medium needs one external
corroborator, one of: CISA-listed address on the direct peer; AI tooling recorded on the
campaign by host telemetry; analyst label; CISA-listed TLS fingerprint (JA4), not common in the
run", and `no_external_corroborator` reads "reaction signals fired, but no external
corroborator: behaviour alone supports AI assistance suspected at low at most". That code is
listed only when the adaptive precondition holds (below it the blocker is the precondition,
given by `next`), and when the family fired but gave no label (`strict` mode, or a telemetry
cap) it reads "reaction signals fired, but no external corroborator: behaviour alone gave no AI
tier here (strict reaction mode or a telemetry cap)" (`aifid.NO_COR_NO_LABEL`; review F3).
`effect` is `behaviour_only` only when no session of the address has an external corroborator:
a corroborated label on another session (possibly medium) is never described as behaviour only
(review F1; vector `aifid_mixed_corroborated`). The pause line
gives the exact median up to 32 reactions; with more, it gives the histogram bin of the median
over all reactions, so it agrees with the band share (R-b): "median pause 2-4 s after 74 WAF
blocks or 403s; 73% in 1-10 s; CV 0.712; under 1 s: 83% of reactions to successes, 27% after
failures". The CLI table (`ips --ip IP --ai-fidelity`) starts each sentence with a capital, as
the app card does ("Observed client behaviour; not proof of AI involvement."). Missing codes form a closed list: `coarse_ts`,
`concurrent`, `few_failures`, `few_successes`, `latency_ambiguous`, `no_latency`,
`pre_redacted`, `no_payload`, `few_blocks`, `no_shape_errors`, `body_only`, `older_aggregate`,
`not_assessable`, `multi_client`, `shared_identity`, `good_bot`, `no_waf`, `no_host_telemetry`,
`no_external_corroborator`.

### 30.7 High fidelity (`hifi.evaluate`, `engine/hifi.js`)

A pure function of the report (and an optional threat list): `{version: 1, rows, near,
considered, truncated, caveats}`. Three families (R15), each piece of evidence feeding at most
one:

| family | strong when | never counts |
|---|---|---|
| `listed` | CISA hits in category `ip` (attributed, not shared egress, not authorized) or `ja4` (high or medium, not a common JA4), with the strength recomputed over those categories only and only when that strength is `strong` (a high hit, or medium hits in both categories; the vendored table's `ip` indicators are all low and its `ja4` ones medium, so with it a CISA hit alone never lists an address and the family comes from threat intelligence in practice); or threat intelligence through `allowlist.intel_reasons` (static `threat_ips`, WEB-031, Splunk `ip_intel`, ES threat activity), the same rules as the allow-list's conflicts (29.5) | every other CISA category: client-written request text, the same evidence as the web family and the kill chain's web stages |
| `telemetry` | an anomaly of this address with `outcome.level == "confirmed"` | `full_chain_observed` alone (per campaign; context only), any status code |
| `web` | `tier_signals` over the address's attack signals without `cisa_ioc`, `threat_intel_ip`, `agent_ua`, `scanner_ua` and `stage_progression` is high, with at least `hifi_web_min_signals` (2) distinct kinds, the row's verdict is likely malicious, and `hifi.web_score` of one of its anomalies (the heuristic risk without those signals, the CISA factors and pattern, and the campaign's kill-chain and success factors) is likely malicious too, so a threat-intel hit or a telemetry join never also supplies the web verdict | the verdict alone |

A row qualifies with `hifi_min_families` (2). CISA and threat intelligence are one family
because ES feeds re-ingest CISA advisories and `ip_intel` comes back as WEB-031. A full kill
chain and a confirmed outcome rest on the same backend episode, so they are one family too. The
AI state is never a family; it is shown for information.

Allow-list (29): rows suppressed by the allow-list are hidden as in the ranking, rows in
conflict are shown with their mark, and `--allowlisted show` / the toggle shows the rest last.
Order: family count, then `max_risk`, then requests (descending; None last, R16), then the
numeric address order of `allowlist.keyOf`.

**Exports** (`hifi.export(rows, fmt, meta)`, `exportHifi`), byte-identical in both engines:

| format | file | content |
|---|---|---|
| `csv` | `<run>.hifi_ips.csv` | `ip,families,family_count,reasons,verdict,attack_tier,max_risk,requests,first_seen,last_seen,campaigns,allowlist,ai_state,ai_signals,blocklist`; ISO times; CRLF |
| `txt` | `<run>.hifi_ips.txt` | one address a line, LF, numeric order. Only single global addresses in canonical form; never trusted proxies, `allow_cidrs`, AFD backends, allow-listed rows (even in conflict, even when shown), shared egress or `multi_client` / shared rows (R17). The CSV's `blocklist` column says `yes` or the reason code |
| `lookup` | `webprint_hifi_ips.csv` | `ip,webprint_hifi,webprint_families,webprint_family_count,webprint_reason,webprint_verdict,webprint_attack_tier,webprint_max_risk,webprint_first_seen,webprint_last_seen,webprint_run,webprint_generated`; epoch seconds (floored); `webprint_generated` is the window end, never the clock; CRLF |

Every cell goes through `csv_cell` / `csvCell` (formula-escaped, control characters stripped,
at most 512 chars). Reasons are fixed templates whose only variables are numbers and ids
matching `[A-Za-z0-9_.:-]{1,64}`: no notable titles, feed text, analyst summary, user agents,
hosts, routes, paths or user names. The app writes nothing to Splunk; the lookup is a file the
user uploads. It must not be registered as a threat-intelligence source, because the next run's
`listed` family would then be circular.

### 30.8 Command line

* `webprint ips --report R [--high-fidelity] [--format table|csv|txt|lookup|json] [--out F]
  [--threat-ips F] [--allowlisted hide|show] [--allowlist F] [--ip IP --ai-fidelity] [--limit N]
  [--config C]`.
* `detect` prints "High-fidelity IPs: N ..." after the top threat IPs; `detect --hifi` embeds
  `report.hifi`; `--ai-reaction-mode raise|strict|off`.
* Config (echoed in `report.classify.config`, exported to `generated/config.json`):
  `react_min_n` 6, `react_script_s` 1.0, `react_llm_max_s` 10.0, `react_llm_share` 0.6,
  `react_cv_min` 0.15, `react_cv_max` 0.9, `react_ok_min` 5, `react_ok_fast_share` 0.5,
  `react_fast_gap` 0.3, `react_contrast` 2.0, `react_slow_share` 0.2, `react_slow_delta` 0.5,
  `react_lat_ambig_s` 0.5, `react_backoff_lo` / `_hi` 1.6 / 2.4,
  `react_rephrase_window_s` 120, `react_rephrase_min` 4, `react_rephrase_share` 0.4,
  `react_follow_window_s` 120, `react_follow_new_max` 3, `react_follow_min` 2,
  `react_follow_share` 0.3, `react_mining_min` 10, `react_apim_validation`,
  `ai_reaction_mode` "raise", `hifi_min_families` 2, `hifi_web_min_signals` 2, `hifi_in_report`
  false. All are floors (`thresholds_basis: "floors"`), not tuned on the baseline.

### 30.9 As built (2026-12-31)

* Stage A (Python engine, synth, tests), B (JS twin and parity, splunk/PARITY.md), C (UI and
  exports, splunk/DESIGN.md 28) and D (documentation and screenshots 44–47).
* Deviations from the first design, all from its review: `penc` hashes the raw-form class
  string, not raw text (R1); the retry rule of the reaction matrix is unchanged (R3); the
  `corroborate` mode and `ai_reaction_alone_max` were removed (R7), so the modes were
  `raise | off` (since the 2026-12-31 decision `raise | strict | off`, with the fixed rule
  constant `react_alone_max` "low" in place of the setting); High fidelity has three families instead of four, with `hifi_merge_intel`
  removed (R15); `MEM.react` is 4 400 B charged per partition, not 1 200 B per session (R14).
* Not in the design: the T contra veto ignores the error pool's sub-second answers to 404s when
  the block pool is the one evaluated, and `multi_client` needs two *browser* families (a tool
  chain that switches clients is one actor and stays assessed).
* Demo (synth seed 7): the family fires on `203.0.113.150` and `198.51.100.160` (the planner)
  and on `192.0.2.45`, the Burp-Repeater look-alike (`fp_repeater_human`, pause and follow), a
  documented gap: it has no corroborator and no adaptive label, so no AI tier.
  `fp_human_pentest` is `contra: human`, `fp_backoff_client` `contra: interactive`,
  `fp_jitter_bot` `contra: replay`, `fp_nat_office` `missing: multi_client`, and
  `fp_waf_fp_user` is not assessable (too few requests) and never counts as rephrasing. No demo
  session is raised (no corroborator). After the 2026-12-31 decision both planner addresses read
  "AI assistance suspected (low, behaviour only)" (`counts.ai.suspected` 2, both low;
  `counts.react.behaviour_only` 2; statement "High-confidence automated attack with adaptive
  behaviour; AI assistance suspected (low: failure-conditioned reaction pattern: pause after
  failures, rephrased after blocks, new parameter after errors; behaviour only, observed, not
  proof)."); `192.0.2.45` (adaptive not at medium), `192.0.2.44` (pause
  contradicted: human) and `185.220.113.107` (pause `band` after R-a; follow contradicted:
  mining) stay "AI involvement unconfirmed", and the pause count drops from 4 to 3. No score,
  verdict, attack tier, campaign or High-fidelity result changed. One address
  qualifies for High fidelity, `203.0.113.150` (telemetry and web; its CISA hits are `string`
  and `ua`, not counted), and 33 have one family.
* Display of the behaviour-only low (splunk/DESIGN.md 28): "AI assistance suspected (low,
  behaviour only)" in the session panel's Execution box, the Investigate AI-fidelity card header
  and the CLI; "suspected · low, behaviour only" in the Threat IPs AI fidelity cell; the session's
  reaction block adds "AI assistance suspected at low from this pattern alone (behaviour only):
  no external corroborator. Medium needs one."; the Overview reaction line counts these
  sessions. None of it shares the styling of AI tooling recorded (the Anomalies AI cell is bold
  only for tooling recorded). The CLI kill-chain header and the session panel's campaign line
  take the campaign's AI state from `campaigns[].classification.ai` ("adaptive automation, AI
  suspected") instead of a fixed "AI unconfirmed".
* Tests: `tests/test_react.py`, `test_hifi.py` (with the R20 cases),
  `test_end_to_end.py` (the synth expectations), `test_js_parity.py` (`test_hifi_exports_identical`
  and the demo reports), `splunk/ui/test/react.test.mjs`, `hifi.test.mjs`, `ui.test.mjs` and the
  browser spec `hifi.spec.cjs`. Screenshots: `splunk/ui/test/browser/shots_hifi.cjs`.

---

## 31. 0.1.7: Application Gateway, traffic features, payload structure, ARTEX marks, KQL export

This section is the as-built contract for the 0.1.7 additions. They are of three kinds:

* **a new source**: Azure Application Gateway access and firewall logs (31.1 to 31.3);
* **descriptive features** that change no score, verdict, attack tier, campaign, High-fidelity
  family or execution label: UA rotation and site-wide spikes, repeated parameter names, header
  sets (31.4), ARTEX worker IDs and self-naming tokens (31.6, 31.7), the KQL export (31.8);
* **one execution-axis sub-signal**: S, varied payload structure (31.5), which can fill the
  payload slot of the reaction family (30.4) and add `adaptive` evidence. The AI ladder (30.5)
  is unchanged: behaviour alone gives at most low, medium needs an external corroborator,
  `ai_suspected` is capped at medium and `ai_confirmed` needs host telemetry.

Sources (cited, not copied; all code, regexes and queries are webprint's own):

* Renzon Cruz, "ARTEX workers leave their ID on your machines" (24 Dec 2026);
* Renzon Cruz, "ARTEX leaves its name in your logs" (25 Dec 2026);
* Wiz, "Inside Agentic Offensive Frameworks: Intent IDs" (25 Nov 2026);
* the research dataset AIR-DS-2026-001 by Renzon Cruz (`r3nzsec`), Hugging Face
  `r3nzsec/air-ds-2026-001-artex-mizan-chain`, CC BY-NC 4.0, gated: one night of an autonomous
  agent attacking a fictional fintech built for the purpose. It is used only as an external
  evaluation source that each user obtains under its terms (31.10). Nothing from it is in the
  repository or the Splunk package, and no threshold was set from it.

Version markers: `IR_VERSION` 4, `SessionAgg` `SCHEMA_VERSION` 3 (1 and 2 still read),
`XM_VERSION` 3, `IPS_VERSION` 6, `RULES_VERSION` 4 (`CLASSIFY_VERSION` stays 2), spill 3,
`MEM.version` 4, `report.traffic.version` 1, `report.artex.version` 1. The package version stays
whatever `__version__` says; these markers are internal.

### 31.1 Application Gateway categories

| record | category / `Type` | short category |
|---|---|---|
| Event Hub, storage, AzureDiagnostics | `ApplicationGatewayAccessLog` | `agw` |
| Log Analytics, resource-specific | `AGWAccessLogs` | `agw` |
| Event Hub, storage, AzureDiagnostics | `ApplicationGatewayFirewallLog` | `agwf` |
| Log Analytics, resource-specific | `AGWFirewallLogs` | `agwf` |

`WEB_CATEGORIES` is `afd, waf, apim, app, agw, agwf`. A stored 0.1.6 configuration whose
category list is exactly the 0.1.6 default is upgraded to include `agw,agwf` (`Config.from_dict`);
an explicitly narrower list is kept. `ApplicationGatewayPerformanceLog` is not read.

**Front-tier semantics.** Application Gateway is a front tier like Front Door for some facts and
not for others. The constants are `config.FRONT_CATS = ("afd","waf","agw","agwf")` and
`AFD_ONLY_CATS = ("afd","waf")` (twins in `engine/config.js`); a lint test in each engine fails on
a literal comparison with `"afd"` or `"waf"` outside `config`.

| Fact | Front Door | Application Gateway |
|---|---|---|
| WAF verdict, `waf_*` signals, Bot Manager, WEB-021 / WAF-00x catalogue rows, `ipstats` WAF tallies, `xmetrics.is_front` | yes | yes (`FRONT_CATS`) |
| JA4 completeness input | yes | yes, when `JA4Fingerprint` is logged |
| socket IP, edge shield, POP, SNI, XFF spoofing | yes | no: `clientIP` is the TCP peer and the access log has no X-Forwarded-For |
| join to APIM on `X-Azure-Ref`, cache busting (FD-00x) | yes | no |
| access to WAF join | `trackingReference` (`t:` keys) | `transactionId` (`x:` keys; never meets a `t:` key) |
| timestamps | 100 ns | whole seconds (`XAcc.res` 1 s: timing signals degrade, 31.3) |
| Assets layer, source labels | Front Door | Application Gateway (`appgateway`) |

### 31.2 Parsing, redaction and the join

**Access rows (`parser._agw`).** `timeStamp` is an alias of `time`. Layer-4 rows (no method and
no URI) are dropped and counted `agw_l4`; the gateway's own loopback rows (`clientIP` 127.0.0.1)
are dropped and counted `agw_internal`. The raw query comes from `requestQuery`, else the part
after `?` of `originalRequestUriWithArgs`, else of `requestUri`; all pre-redaction features
(31.4 to 31.7) run on it, and then it is redacted like every other query. `serverStatus` is
`origin_status`, `serverRouted` the backend host (and `forwarded`), `error_info` the error
(hostile error codes join the existing set), `timeTaken` seconds become `latency_ms`,
`JA4Fingerprint` is `ja4`. The id is `agw|<transactionId>`. `WAFMode` travels in
`WebRequest.waf_mode` to the join, which clears it.

**Firewall rows (`parser._agwf`) -> `WafHit` with `src = "agwf"`.** Rule sets DRS, CRS (counted
like DRS), Bot Manager and custom rules. The rule group comes from `ruleGroup` when present,
else from the rule id through the exported table `waf.AGW_GROUPS` (CRS id ranges, the
Microsoft threat-intelligence prefixes, the Bot Manager classes); an unknown id is `GENERAL` and
counted `agwf_unknown_rule`. Actions: `Matched` -> anomaly scoring, `Detected` -> block in
detection mode ("would have blocked"), `Blocked` -> block in prevention mode, `Allowed` -> allow.
The rule message is never read, because it quotes the matched value.

**Redaction at parse time.** `DetailedData` / `details.data` is rewritten with the variable kept
and the value replaced through `redact_match_value`, as for a Front Door match value: a
password-like name gives `***`. ModSecurity collections map to the Front Door variable names;
a name is kept only for named collections, so a bracketed URI value is never kept as a "name".
The Event Hub sink (`redact_record`) redacts `requestQuery` and both URL fields, rewrites
`DetailedData`, and reduces `details` to the redacted data (message, file and line dropped).

**Join and WAF mode (`correlate`).** Access and firewall rows join 1:N on `x:` + transactionId
within `join_ttl`. An explicit `Blocked` or `Detected` action sets the mode of its row; the
access row's `WAFMode` fills only rows without one (`Matched`, `Allowed`, empty).
Disagreements are counted `agw_mode_conflict`, joined access rows `agw_join`. `waf.verdict`
blocks only with a block row in prevention mode: **a `Detected` row never blocks**, whatever the
access row says, so a Detection-mode WAF match is a match, never a block and never a success.
Firewall rows with no access row become one waf-only request of category `agwf`.

**Proxies.** An `agw` row whose `clientIP` is in `afd_backend` is `via_afd`, one in
`trusted_proxies` is `via_proxy`; an App Service row whose caller is in the new `agw_subnets`
list is `via_agw`. All three are keyed as `origin:` sessions, never as an attacker `ip:`. The
heuristic Front Door -> Application Gateway join (D9) did not ship: behind Front Door without
Front Door logs, every AGW row is `origin:` and no attacker address exists (README, Known gaps).

**IR 4 and SPL.** New slots for `agw` and `agwf`; the `agwdata` reducer lets only the redacted
match data leave Splunk. The generated category `case()`, the web terms, `wp_t1` and
`webprint_skew` (`timeStamp`) include the new categories. No sourcetype is added: a Log
Analytics export under another sourcetype is read by repointing `webprint_sourcetype`.

**CISA.** `rules/compile.py` FIELDS gain the AGW fields (and JA4 coverage). Recompiling moved
the table digest (tag `c261455@aeb3d58b7298`); `compat_digests` keeps the 0.1.6 digest, so
stored indicator keys of older sink archives stay valid. Ids, needles and hits are unchanged
(asserted).

**Catalogue.** `AGW-001`, "WAF in Detection mode: attack matches not blocked", documents the
coverage of the existing `waf_bypass_success` signal. The WAF rows and WEB-021 list `agw` and
`agwf` as sources.

**Credential guessing answered 200 (R33).** A new branch of `credential_stuffing`, tag
`login_post_repeat`, severity 2: at least 30 POSTs to a login route, at least 90 % answered 2xx,
the largest answer at most 105 % of the mean size, and a mean interval of 10 s or less. It was
added because such guessing returns a sign-in page with 200 and so never counts as a failed
login. It moves nothing on the default demo.

### 31.3 Whole-second timestamps

AGW logs whole seconds. An all-AGW session has `XAcc.res` 1 s, so the pause after failures (T)
is `missing: coarse_ts`, concurrency is coarse and the completeness score loses the
millisecond-timestamp weight. Nothing is interpolated. Inside one second the order of log rows is
arbitrary (Log Analytics exports are unordered), so a reaction pair (P, F or S) whose two
requests share a second is counted as `tied` and left out, and UA switches count only across
different seconds (R31). At 100 ns resolution this changes nothing. On AGW-only data the
reaction family can therefore fire only through F plus P or S. The Data view says "Application
Gateway logs whole seconds: timing signals that need the order within a second are not
measured", from the counter `f_ms_ts_agw`.

### 31.4 Traffic features (items 1 to 3; descriptive only, D1)

All values that need raw text are computed in the parser before redaction and leave it as
integers or normalised names. Nothing here feeds a signal, pattern, risk factor or label.
Blocks: `features.traffic` per session (from `xm.traffic`, `TAcc` allocated lazily on the second
distinct UA, a repeated name or a header set), compact `results[].traffic`,
`ips.rows[].traffic` and `report.traffic`.

**UA rotation** (`traffic.ua_rotation`). Per session: distinct UAs (64-slot table), the most
distinct UAs in any `ua_window_s` (300 s) window, consecutive switches (across different
seconds), the median requests per UA. States:

* `rotating`: at least `ua_rot_min_distinct` (5) UAs, `ua_rot_min_window` (4) in a window, a
  switch share of at least `ua_rot_switch_share` (0.3), a median of at most `ua_rot_med_max` (3)
  requests per UA, **and**, where JA4 is logged, at most two JA4 values;
* `rotating_or_shared`: the same without that JA4 proof, worded "many user agents from one
  address (rotation by one client, or several clients behind NAT)" (R29);
* `contra: stable_clients`: five or more UAs used for more than three requests each
  (several browsers behind one address, or one client cycling a few UAs);
* `not_rotating`; missing `few_requests` (under 10), `no_ua`, `not_ip`, `good_bot`.

**Site-wide spikes** (`report.traffic.ua_series`): distinct UAs per bucket (hourly up to 14 days,
else daily, at most 400 buckets) from a per-bucket KMV sketch (`ua_kmv_k` 128: exact below k),
merged across partitions by union of minima. A bucket is a spike at `ua_spike_min` (50) distinct
UAs and `ua_spike_ratio` (4) times the lower median of the previous `ua_spike_hist` (24) non-empty
buckets; before `ua_spike_min_hist` (6) buckets it is `short_history`. The wording is "rose",
never "new". Top addresses are "addresses whose busiest bucket is this one".

**Repeated parameter names** (`route.query_pollution`, packed `qpol`): repeated names,
repeated names with conflicting values, the highest repeat count and a name mask, computed on
the raw query; array names (`a[]`) and empty names are skipped, more than 64 pairs counts
`hpp_truncated`. Values are compared inside the call and never stored. Wording: "repeated
parameter names (common in multi-select forms; can also be HTTP parameter pollution)"; never
"attack" (R30).

**Header sets and expected headers.** Only API Management logs header names (the ones its
diagnostic setting lists). `hset` is a hash of the sorted header names; `hpres` a presence mask
of ten expected browser headers plus source bits. App Service gives cookie and referer presence
(the IR cookie slot is `present`: `"1"` or empty, never the value), Front Door referer only,
Application Gateway nothing (`missing: no_headers`). "Expected header absent" is claimed only for
headers the same source logged at least once in the run (the logged mask is per source:
apim, app, afd). A set is rare at most `hset_rare_max_entities` (2) entities and under
`hset_rare_share` (1 %) with at least `hset_rare_min_pop` (20) API entities. Novelty against a
baseline is **not** implemented in 0.1.7 (profiles keep their on-disk layout), so the block says
`older_baseline` or `no_baseline`, never "new".

### 31.5 Payload structure and entropy (item 4): the sub-signal S

**Measurement** (`route.payload_shape4`, in the shape memo). For each decoded query value of at
least 4 characters: the Shannon entropy in bits per character, computed with the exported `LOG2`
table (never `math.log` / `Math.log`, for byte parity), non-ASCII code points as one class,
quantised `q = round(H * 32)` with banker's rounding; an integer repetitiveness from distinct
bigrams; `q_max` and the value count. Packed as `pstat`. The class-shape `pshape` of 30.2 stays
the structure measure. Only these integers leave the parser.

**Accumulation** (`xmetrics.SAcc`, lazy): only requests with non-empty route payload kinds count
(a WAF-only match or the `sensitive` flag does not, R21). A 64-slot shape table with a family
mask per shape, up to 8 route families, a 10-bin entropy histogram, integer q sums, and
**reactions**: a new shape directly after a non-404 4xx or a 5xx on the same family
(same-second pairs are ties).

**Evaluation** (`react.payload_variation`, twin in `engine/react.js`), in order:

1. `missing`: `pre_redacted` (no shaped value, pre-redacted input) or `few_payloads` (fewer than
   `pv_min_n`, 8);
2. `contra: sweep`: shapes also seen on another route family make up at least `pv_sweep_share`
   (0.5) of the distinct shapes (one payload list over many routes: a DAST scanner);
3. `contra: template`: the top shape holds at least `pv_template_top` (0.6), or distinct / n is
   under `pv_distinct_lo` (0.2);
4. `contra: random`: at least `pv_random_share` (0.7) of the values at `pv_random_bits` (5) bits
   per character or more, with a q coefficient of variation under `pv_random_cv` (0.15);
5. **fired**: distinct / n at least `pv_distinct_min` (0.5) (variety), at least
   `pv_struct_share` (0.6) of the values in [`pv_h_lo`, `pv_h_hi`) = [2, 5) bits per character
   (structure), at least `pv_focus_share` (0.6) of the requests on at most two route families
   (focus), and at least `pv_react_min` (4) reactions;
6. otherwise `band` (`low_variety`, `unstructured`, `unfocused`, `no_reaction`).

**Effect.** S fills the reaction family's payload slot (30.4) when P did not fire; the letters
read `T+S` or `S+F`. This matters in WAF Detection mode, where nothing is blocked and P is
`few_blocks` by construction. S's contras never veto the family. Rule items: `a_payload_var`
(adaptive, group adaptation, weight 2, only on `fired`) and `a_x_template` (contra, weight 1).
A label takes the maximum weight per group, so on a session with other adaptation evidence S
changes nothing. S is never an external corroborator and never counts in k (30.5). It is packed
in its own word `sx` (state, n, distinct, `slot_s`, missing codes), because the 0.1.6 reaction
pack has no free bits. The AI-fidelity list (30.6) gains S lines; the LLM analyst sees none of
it (`features.traffic` and the S lines are dropped from the prompt, the because-line placeholder
covers them). Thresholds are first-principles floors, checked on the synthetic cases only.

D10 as built: S can newly give "AI assistance suspected (low, behaviour only)" only where the
client varied structured payloads right after error responses on one or two routes, on a
session already labelled adaptive at medium or above. On the default demo no label changed.

### 31.6 ARTEX worker (intent) IDs (item 9)

**Grammar** (`marks.py`, twin `engine/marks.js`, ASCII-only regex sources exported to the
browser):

* worker ID: `i` plus 2 to 7 digits, bounded on both sides by `/ \ _ - space ' " = .` or the
  string ends; excluded (case-insensitive) `i16 i32 i64 i128 i386 i486 i586 i686 i915` plus the
  configurable `worker_excl_extra`;
* task path: `tasks/<n>/i<id>`;
* loot name: `i<id>_<host>__<path>` with `__` as the separator, decoded to the worker, the source
  host and the path, with user-profile segments replaced by `<user>` (D5) and e-mail, JWT,
  base64 and token-like segments replaced by placeholders (R5); host names are kept;
* random-ID guard (R1), chunk by chunk: GUIDs, hex of 16 or more, JWTs and mixed-case base64 are
  not scanned; chunks with `__` are exempt so loot names survive.

**Where** (before redaction; only IDs, task numbers and decoded loot names are kept): the
decoded URL path and decoded query **values** of every web source (AFD, APIM, App Service, AGW;
D2) and of the AFD / AGW WAF `requestUri`, never parameter names, never a pre-redacted query, and
for password-like parameters (the R2 list plus `pw`) only a redacting class (`secret_class`: the
keyword and the shape of each part, `N`, `<hex8>` or `<a>`, so no letter of the value is kept),
with any loot name of such a value dropped (its worker ID stays). A web value that fails the raw
gate but holds a percent-encoded letter or `%25` is decoded (at most two rounds) and gated
again, so `%61rtex_out` and `/tasks/7/%69314` are read as the KQL hunts (`url_decode`) read them; Defender `ProcessCommandLine`, `FolderPath`,
`InitiatingProcessCommandLine`, `FileName`; Entra audit target display names and the
`DisplayName` / `KeyDisplayName` / `KeyDescription` members of the parsed `newValue` (never key
ids or hints, R4); Key Vault object names (hashed when `extras_hash_names` is on, R3: the hash
and `secret_class`, never the name's letters); AKS object
names and namespaces and the request path (31.7). User agents are not scanned: CISA and
`agent_ua` cover UA claims (R28). A literal gate runs before any regex or cache lookup, and the
memo is bounded (R39).

**Counting.** Once per joined request (the access row wins, else the first firewall row, R25).
Web IDs count only on attack-like requests: payload kinds, a joined WAF attack-group match, or a
session with an upload or web-shell signal (R22); others are counted in
`suppressed.not_attack_like`. Task paths and loot names count anywhere. Bare IDs from extras
never become events (R24).

**Score** (`artex.build`): a full task path 3; `artex`, `artx` or `pentest` in the same field 2;
another shown ID within +/- `worker_near` (50) first seen within one day from the same address or
campaign 1; the same ID on more than one host or source within the run 1; a lifetime under
`worker_lifetime_s` (1 day) 1, counted only when the run spans three times that, else
`missing: short_run` (R23); a decoded loot name 2 (0.1.7 review: a loot name is as specific as a
keyword; not a strong-evidence item). Shown from `worker_show_min` (2) **and** only with an
anchor of its own (`task_path`, `keyword`, `loot` or `multi_host`): `near_id` and
`short_lifetime` describe relations and timing, and a scanner crawling a small `i<digits>`
catalogue earns both on every ID; such IDs are counted in `suppressed.relation_only`.
**Back tiers (review).** A back-tier row that a logged front tier forwarded (an `origin:` view of
an App Service row with `via_agw` / `via_apim` / `via_afd`, or of an Application Gateway row with
`via_afd`) is the same request as the front tier's row, with no request join. `MAcc` flags it
with that front tier (`F_BACK` / `N_BACK`); when the front tier's kind is in the run, `build`
drops the occurrence (no second source kind, no second host, no doubled count; counted in
`suppressed.back_tier`). Without the front tier's logs the back-tier row is all there is and
counts. A row from a trusted proxy (`via_proxy`) has no logged front tier and counts. **Confidence**: a shown ID is a
`lead` ("worker-ID-like token; lead, not attribution"); `strong` needs `worker_strong_min` (2)
of {the same ID on two hosts or sources within `worker_multi_host_s` (600 s), concurrent shown
IDs on the same address or campaign, a full task path, a keyword}. **Namespace guard**: more than
`worker_ns_max_ids` (200) IDs of one family on a host, or one ID used by `worker_ns_min_ips` (5)
or more addresses, is an application's namespace (`suppressed.app_namespace`), unless the ID
has its own evidence. Absence is never "not ARTEX".

**Host layout (D3, strict).** A task path in a Defender command line is a host artefact but a
layout heuristic of ours with operator-chosen names. It raises the worker's confidence and adds
"ARTEX worker layout seen on host {device} (heuristic; not counted as AI tooling)" to the
campaign; it never sets "AI tooling recorded", which still needs a CISA host artefact joined at
high confidence.

**Data.** `WebRequest.marks`, `WafHit.marks`, `ExtraEvent.marks` (compact `;`-joined entries);
`SessionAgg.marks` (schema 3) accumulated by the lazy `MAcc`; `XMarks` in X-REDUCE (bounded
stream and ID map); `PartAcc` per detect partition, spilled as `artex*.run`. Marks are never
persisted in baseline state (R6). Outputs: `report.artex` (`workers`, `workers_authorized`,
`loot`, `names`, `generic`, `layout`, `suppressed`, `sources` with `in_run` / `not_in_run`,
`gaps: ["smb"]`, `caveats`, `config`, `truncated`), `ips.rows[].artex` (workers, strong, names,
best) and `campaigns[].artex` (members plus extras joined by address). None of it enters the
campaign key, membership, kill chain, `agentic`, a score or a label. `allowlist.apply` marks
allow-listed entries (`allowlisted: true`) and the roll-ups of allow-listed addresses and of
campaigns whose addresses are all allow-listed; the view model moves them to "authorised
testing" with the authorised note (like `cisa_authorized`) and out of the counts; a re-apply
strips the marks first.

### 31.7 ARTEX self-naming (item 10) and the marks-only sources

**Matching.** Gate `artex|artx|pentest` (case-insensitive) on decoded named field values (query
values decoded with `+` as space, paths without, at most two rounds). `startexperience`
(Windows StartExperiencesApp) is replaced by a space before matching. A token must not touch a
letter or digit on either side (R27) and follows a fixed grammar: the keyword and up to three
`_` / `-` suffixes of 1 to 16 letters or digits, at most 40 characters, lower-cased. Each token
keeps a class (digit runs -> `N`, an 8-hex segment -> `<hex8>`: `artex_<word>`,
`artex_<word>_N`, `artx_<hex8>`) and its literal (D4); never the surrounding value. SQL
identifiers are read from requests with an injection marker only (for the generic prefix below).

**Confidence.** A name hit is a lead: "self-naming token (client-written; not attribution
evidence)". `pentest` may be the user's own team: a hit from an address or identity in
`cisa_authorized` or the IP allow-list moves to "authorised testing" ("check it is your
test"); without such an entry it reads "could be your own penetration test; add the tester to
cisa_authorized or the allow-list". A `pentest*` hit on a session with no attack-like request is
"benign context". **Strong** only with worker IDs from the same source and address, a non-bare
literal in two or more source kinds, or a named odd prefix; a `pentest*` token never becomes
strong through cross-source or prefix evidence, and bare keywords never count for cross-source
links (R26). Most of an agent's requests carry no name (the article reports about 92 % for the
night it describes), so every address with a hit links to Investigate: the requests without the
name are the rest of the activity.

**Generic odd prefix (low).** A leading `[a-z]{4,12}` prefix before `_` or `-` that is not in the
exported stop-list, seen in two or more source kinds, at least one of them a web SQL identifier:
"the same unusual prefix in {kinds}; generic pattern, lower confidence".

**Marks-only sources (D7, R41).** `aks_audit` (kube-audit and kube-audit-admin in the Event Hub
and AzureDiagnostics shapes; the `AKSAudit` / `AKSAuditAdmin` tables) and `dns`
(`DNSQueryLogs`, `AZFWDnsQuery`, and the query name from the `AzureFirewallDnsProxy` text
[unverified layout]). A record with no mark is dropped and counted (`extras_rejected_aks`,
`extras_rejected_dns`; raw and IR differ by design, `KNOWN_DIFFERENCES`). `requestObject` and
`responseObject` are never read. They make no episode and no kill-chain stage. The CLI reads
them when such files are given; in the Splunk app they are **off by default** (Settings), because
the search would have to scan the kube-audit and DNS volume before the SPL gate filters it
(macros `webprint_extra_terms_marks`, `webprint_ir_extras_marks`). SMB share names are a gap: no
source webprint reads carries them (`report.artex.gaps`); the KQL export hunts them in
`SecurityEvent` 5140 and `DeviceEvents`.

**Relation to the CISA rule (R28).** Marks are separate from the CISA ARTEX indicators (26):
they never feed `cisa_ioc`, `agent_ua` or a pattern. Views that show both say "CISA indicators
are rule-based and can raise a score; ARTEX marks beside them are leads only".

### 31.8 KQL export (item 5; `kql.py`, twin `engine/kql.js`)

`export(report, opts)` is a pure function of the report and the options, with the same bytes in
both engines (`generated/kql_vectors.json`, golden files in `tests/fixtures/kql/`). It writes a
`.kql` text of self-contained hunting queries for Microsoft Sentinel / Log Analytics. They only
read; the analysis stays in Splunk, and nothing is sent anywhere.

* **Sections** (`--what`): `hifi` (the High-fidelity block-list rows, 30.7), `threats` (attack
  tier high or medium, with the catalogue ids of each address in a comment, at most 20),
  `workers` (the shown worker IDs, plus a generic hunt for task paths, loot names and, on the
  Defender tables, bare IDs minus the exclusions), `names` (the generic self-naming hunt with a
  `known` flag for the report's literals and classes), or `all`.
* **Tables** (`--tables`): Application Gateway (`AGWAccessLogs`, `AGWFirewallLogs`,
  AzureDiagnostics), Front Door access and WAF (AzureDiagnostics), `ApiManagementGatewayLogs`,
  `AppServiceHTTPLogs`, `DeviceProcessEvents`, `DeviceFileEvents`, `AuditLogs`, Key Vault
  (AzureDiagnostics, `AZKVAuditLogs`), `AKSAudit`, `AKSAuditAdmin`, kube-audit in
  AzureDiagnostics, `DNSQueryLogs`, `AZFWDnsQuery` and the SMB gap tables. Templates whose
  schema is not verified on Microsoft Learn are titled `[unverified]`. AzureDiagnostics columns go
  through `column_ifexists`.
* **Look-back** (`--lookback`): the run window plus and minus one day, or 7, 14 or 30 days
  before the run's end.

**Injection prevention.** Templates are constants. Every inserted value is re-validated at
emit time with full-string, ASCII-only grammars (R10): canonical IPs (IPv4-mapped forms,
leading zeros, scope ids and a CIDR given as an address are refused), CIDRs without host bits,
worker IDs `^i[0-9]{2,7}$` minus the exclusions, tokens `[a-z0-9][a-z0-9_-]{2,39}`, catalogue
ids `[A-Z]{2,5}-[0-9]{3}`, times in 2000..2100. Strings go through `kql_str` (printable ASCII
only, `\` and `"` escaped); lists are `dynamic([...])`. The class regex is built only from the
fixed class table. Host names, paths, user agents and free text never enter a query. A
hostile-report property test and a minimal KQL token checker run on every export.

**Exclusions (R12).** CISA-authorised, allow-listed (any level) and authorised-tester addresses,
and authorised or allow-listed workers and names, never enter a list. Bare keywords are not
listed as literals; the generic hunt covers them. IPv4 uses `in`, IPv6
`ipv6_is_in_any_range`. The header records the run id, the window and counts only (queries,
addresses, IDs, literals, skipped classes, refused values); the notes say "leads, not
attribution; absence is not evidence" and cite the sources above.

**Entry points.** `webprint kql --report R [--what] [--tables] [--lookback] [--max-ips 500]
[--threat-ips F] [--allowlist F] [--out F]`, `detect --kql F`, and in the app the Threat IPs
Export menu, the High-fidelity bar and "KQL for these workers" (file `<run>.webprint.kql`; the
toast gives the query count; only the two option words are stored in `localStorage`).

### 31.9 Synthetic fixtures and the second demo

`webprint synth --scenario agw-artex` (`synth_agw.py`, seed 17, deterministic) writes three
baseline nights and one attack night as Log Analytics rows plus Event Hub, AzureDiagnostics and
canonical variants. It is written from public field schemas and generic attack stages only,
with contoso names and documentation addresses: an agent address that does recon, SQL
injection on a tracking parameter (matched and detected, mostly answered 200), upload abuse and
`.ashx` web-shell polling, sign-in guessing answered 200, fictional tool downloads and
credential artefacts (names built at run time, R37), a secrets file served, a Prevention-mode
hour, fictional worker IDs, a task path, a loot name and self-naming tokens; a validation
client, a DAST sweep over six route families (must read `sweep`), a browser rotator (must read
`rotating_or_shared`), and decoys (`I386` folders, random ids with `artx` inside hex,
`StartExperiencesApp`, an allow-listed tester's `pentest` path, shop item IDs). No value, path,
token, ID, count or time range of the AIR-DS dataset is used (R34).

The default demo (seed 7) is unchanged in every score, verdict, tier, campaign, High-fidelity
row, CISA hit and execution label (`tests/fixtures/golden_016.json`,
`test_v017_invariants.py`); it gains only additive blocks (`traffic`, an empty `artex` with
`sources`). The scenario is the second demo report, `docs/demo/data/agw/` (D6), opened from the
Data tab ("AGW + ARTEX demo"); the browser checks it against the Python report byte for byte.

### 31.10 Local evaluation on AIR-DS-2026-001 (never committed)

`webprint eval-dataset --agw-access PATH [--agw-firewall PATH] [--extra PATH] [--ip IP]` reads
a copy of the dataset that the user obtained from Hugging Face under its licence. It runs
`detect` in a temporary directory (every output, spill, cache and baseline path forced into it,
persistent caches off, removed in a `finally` block), refuses `--out` inside the repository or
`~/.webprint`, and prints aggregates only: rows per category, join rate, WAF mode mix, timestamp
resolution, the top addresses with their signals and catalogue ids, the T / P / F / S states for
one address, and worker and name counts. `tests/test_airds_eval.py` (marker `airds`) is skipped
unless `WEBPRINT_AIRDS` and `WEBPRINT_AIRDS_IP` are set; its assertions are generic checks, never
tuning targets, and it asserts the checkout is unchanged afterwards. No evaluation number is
quoted in the repository.

### 31.11 Memory, parity and privacy

* Memory: `TAcc`, `SAcc` and `MAcc` are lazy and fixed-size; per-address traffic state is
  allocated only for addresses with a multi-UA or repeated-name session (R38). `MEM.version` 4
  adds `session`, `traffic`, `marks`, `ipTraffic` and the site-wide `siteKmv`
  (splunk/PERFORMANCE.md).
* Parity: every new function has a JS twin; thresholds, tables, the LOG2 table and regex sources
  are exported by `webprint.jsexport`. The default demo and the AGW scenario reports, and their
  KQL files, are byte-identical in both engines (splunk/PARITY.md).
* Privacy: raw query values, header values, cookies, match values, command lines and the text
  around a mark never leave the parser. Reports carry integers, normalised names and tokens of a
  fixed grammar, and decoded loot paths with `<user>`. Progress events, toasts, breadcrumbs and
  `localStorage` hold no address or token. A canary sweep test (R7) checks this end to end.
* Defender hygiene: tool names, credential-artefact names, web-shell parameters and SQL stacked
  statements in fixtures are built at run time from fragments or r18-encoded; `av_scan --demo` and
  `--repo` cover `docs/demo/data/agw/` and the KQL goldens.
* Tests: `test_parser.py`, `test_waf.py`, `test_traffic.py`, `test_route.py`, `test_react.py`,
  `test_marks.py`, `test_kql.py`, `test_ir.py`, `test_end_to_end.py`, `test_v017_invariants.py`,
  `test_js_parity.py`; `splunk/ui/test/v017.test.mjs`, `v017_ui.test.mjs`; browser specs
  `workers.spec.cjs`, `traffic.spec.cjs`. Screenshots 48-52: `splunk/ui/test/browser/shots_v017.cjs`.

## 32. 0.1.8: baseline at scale (pointer)

0.1.8 changes how the Splunk app fetches and sizes a baseline; the Python engine's detection is
unchanged and every exact report is byte-identical to 0.1.7. The browser side is specified in
splunk/DESIGN.md section 30; the Python pieces are:

* `webprint/budget.py`: the sampling block of a sampled baseline (`v`, `method` "tiles",
  `tile_s`, `blocks`, `est_rows`, `total_rows`, `fraction_bp`, `min_bp`, `strata`,
  `budget_rows`; integers and one word), `check_sampling`, `parse_sampled`, `sampled_arg`, the
  report, prompt and KQL lines, and the constants exported to the browser
  (`jsexport.tables()["baseline_budget"]`: the tile ladder, the 2 % default minimum, the job
  and quota constants).
* `ir.py`: `run --baseline-window "a,b;c,d" --baseline-sampled "method=tiles;..."` writes the
  block into the state (format 3; an exact state stays format 2) and `report.sampling.baseline`;
  `fetch --edge-pad` (the pad only at the window's edges, disjoint `_time` slices, as the
  browser's job path) and `fetch --window-pushdown` (the SPL window clause from integers,
  `window_where` / `window_web_search`, twins of `spl.js`).
* `engine.py` loads and validates format 3; `cli.py baseline --append` refuses a sampled state;
  `analyst.py`, `promptexport.py` and `kql.py` carry the one sampled line.
* `webprint/statedigest.py`: the canonical state digest (test and diagnostics only), the twin
  of `engine/statedigest.js`; Node, Chromium and Python agree on the demo and AGW states
  (splunk/PARITY.md "0.1.8 stage C").

The planner that chooses the blocks (census model, quota-sized slices, tile ladder, strata,
refusals) runs only in the browser; Python takes its blocks and block as inputs, so the same
sampled baseline is reproducible from the CLI byte for byte. Sampling never changes a score
rule, and execution labels never change scores. Known gap: a time-block sample of 1-3 % has not
been measured against an exact baseline (the quality gate of 0.1.10, with the entity sample).

## 33. 0.1.9: the sliced baseline build in Python (pointer)

The browser builds a Splunk baseline in 6 h UTC cells (splunk/DESIGN.md "Sliced baseline
build"); Python has the twin, for the CLI and for parity:

* `webprint/sliced.py`: the cell plan (`cells_of`, the twin of `cellPlan`), the partition of IR
  or log records into cell files, `CellBuilder` (MAP with `parallel.map_item`, the T join with
  its carry and the join-span guard, the B join as a resumable `correlate.JoinBSweep`, REDUCE
  with the session carry), `flush_carry`, `finalize_days` (the one-shot's AggRun), the stored
  cells (`PartialStore`: this engine's own format, not the browser's) with reuse, fresh day-start
  variants, rebase through the heads, resume and expiry. `webprint/treecodec.py` is the
  order-preserving encoding of partials and carries.
* `ir run --baseline-days [--cell-s S] [--partials DIR] [--partials-ttl-h H]` and
  `webprint baseline --baseline-days ...`: the same state and report as without the flag.
  `--partials` files hold entity IP addresses; the directory is never defaulted under the
  repository (`.gitignore`: `partials/`, `*.wpy`, `*.wpc`, `*.wpp`, `*.wpk`).
* `ir fetch --cells`: the browser's cell plan of a baseline window (per cell, its window clause
  and edge-padded slices), so a browser baseline = `ir fetch --cells` + `--baseline-days`.

The Python one-shot stays the reference; the sliced build equals it (merged run, parse counters,
state digest) and the browser's (splunk/PARITY.md "The Python sliced baseline twin").

The browser side of 0.1.9 (compact records, the cells and their carry, the join-span guard, the
finalize, the stored cells in OPFS, resume, reuse, the lifetime and quota eviction, MEM 6 and the
raised exact threshold) is splunk/DESIGN.md section 31; the measurements are
splunk/PERFORMANCE.md "Baseline in slices (0.1.9)", the equality matrix splunk/PARITY.md "0.1.9
in summary". The Python engine's detection and every exact report are unchanged.
