# webprint for Splunk Cloud

This folder holds the Splunk Cloud app for webprint (app id `webprint`) and everything needed to
build, vet and test it. The app runs the webprint engine **in the analyst's browser**: Splunk runs
one search that turns each Azure Event Hub record into a short row, and the browser tab does the
rest (sessions, fingerprints, vector store, OUTLIER and CLUSTER detection, pattern library,
archetypes, motifs, campaigns, kill chains, triage and the charts). The browser engine gives
**byte-identical reports** to the Python engine in `../webprint/` on the same rows.

* Part 1 is for Splunk administrators and analysts: install, set up, use, tune Edge, fix problems.
* Part 2 is for developers: build, package, vet and test.

The design is in [`DESIGN.md`](DESIGN.md); parity with Python in [`PARITY.md`](PARITY.md); the
vetting results in [`APPINSPECT.md`](APPINSPECT.md); speed in [`PERFORMANCE.md`](PERFORMANCE.md);
the last docker end-to-end run in [`docker/RESULTS.md`](docker/RESULTS.md). The app's own
user guide, shipped inside the package, is [`app/webprint/README.md`](app/webprint/README.md).

![Overview](app/screenshot-overview.png)

---

# Part 1: Installing and using the app

## 1. What you need

| Need | Why |
|---|---|
| Splunk Cloud Platform (Victoria or Classic), or Splunk Enterprise 10.4 or later, with Splunk Web on **HTTPS** | HTTPS makes the page a *secure context*, which turns on WebGPU, the Origin Private File System (OPFS) and Web Locks. Splunk Cloud is always HTTPS. Over plain HTTP the app still works on the CPU paths and says so in a banner. |
| The **Splunk Add-on for Microsoft Cloud Services** (Splunkbase 3110), collecting the Azure diagnostic logs from Event Hub | It writes the records with sourcetype `mscs:azure:eventhub`. On Splunk Cloud, install it from *Apps > Find more apps* (it is Cloud-vetted) and configure the Event Hub input on your Inputs Data Manager or a heavy forwarder. |
| Azure diagnostic settings that stream to that Event Hub | Front Door access logs (`FrontDoorAccessLog`) and WAF logs (`FrontDoorWebApplicationFirewallLog`), API Management `GatewayLogs`, App Service `AppServiceHTTPLogs`. Optional, for the kill chain: Defender for Endpoint `DeviceProcessEvents` (streaming API), Key Vault `AuditEvent`, Entra `AuditLogs`, `SignInLogs`, `MicrosoftGraphActivityLogs`. |
| Microsoft Edge or Google Chrome 120 or later on the analyst's computer | The engine uses module workers, WebAssembly SIMD, OPFS, `DecompressionStream`, and WebGPU when there is a GPU. |

The app ships no inputs, indexes, saved searches, lookups, KV store collections, custom
commands, REST handlers, scripts, binaries, `web.conf` or `server.conf`. It needs nothing on the
server side beyond the add-on above.

## 2. Install on Splunk Cloud

Splunk Cloud only installs private apps that pass Splunk's vetting. The package passes the same
checks locally (part 2, section 9: 0 errors, 0 failures, 0 future failures for the `cloud` and
`private_victoria` tag sets; one justified warning).

**Victoria Experience** (self-service):

1. Get `webprint-<version>.spl` (build it with `npm run package`, or take the release file and
   check it against its `.sha256`).
2. In Splunk Web: *Apps > Manage Apps > Install app from file* (Victoria shows *Upload App*).
   Choose the `.spl`, accept the terms and upload. Splunk Cloud runs AppInspect on it; the
   upload page shows the report. Install after it passes. No restart is needed.

**Classic Experience**: install it with the *Admin Config Service* (ACS) private-app endpoint
for Classic stacks, `POST https://admin.splunk.com/<stack>/adminconfig/v2/apps`, sending the
`.spl` with your ACS token in `Authorization` and an AppInspect token (from the login step
below) in `X-Splunk-Authorization`; ACS runs the vetting and installs the app. Or open a request
with Splunk Cloud Support and attach the `.spl`. (The `apps/victoria` endpoints are for Victoria
stacks only.) Check the current ACS documentation for your stack before you start.

**Pre-vetting** (optional): run the AppInspect API yourself before uploading:

1. Log in with your splunk.com account to get a token:
   `curl -u <splunk.com user> https://api.splunk.com/2.0/rest/login/splunk`.
2. Submit the package: `curl -H "Authorization: bearer <token>" -F "app_package=@webprint-<version>.spl"
   -F "included_tags=private_victoria" https://appinspect.splunk.com/v1/app/validate`.
   Use `included_tags=private_classic` for a Classic stack.
3. Poll `https://appinspect.splunk.com/v1/app/validate/status/<request_id>` until it is
   `SUCCESS`, then read `.../report/<request_id>`.

**Upgrades**: install the new `.spl` the same way. Every version has its own `[install] build`
number in `app.conf`, so browsers load the new bundles at once. (If you ever reinstall the *same*
version on Splunk Enterprise, visit `https://<splunk>/en-US/_bump` and press *Bump version*, or
the old bundles stay cached.)

## 3. Point it at your data (macros)

The searches read the data through two macros. Edit them in *Settings > Advanced search > Search
macros*, app **webprint** (or from the app's *Data* tab, link *Edit the macros*):

| Macro | Default | Set it to |
|---|---|---|
| `webprint_index` | `index=azure` | the index or indexes that hold the Event Hub data, e.g. `(index=azure_web OR index=azure_sec)` |
| `webprint_sourcetype` | `sourcetype="mscs:azure:eventhub"` | your sourcetype, if your add-on input renamed it |

The other macros (`webprint_base`, `webprint_web_terms`, `webprint_extra_terms`,
`webprint_records`, `webprint_ir_web`, `webprint_ir_web_body`, `webprint_ir_tail`,
`webprint_target_ips`, `webprint_ir_extras`, `webprint_census`, `webprint_extras_census`,
`webprint_skew`, and for the marks-only sources `webprint_extra_terms_marks`,
`webprint_ir_extras_pre_marks`, `webprint_ir_extras_marks`, `webprint_ir_extras_marks_nocisa`
and `webprint_extras_census_marks`) are generated from the engine (`python -m webprint.ir macros`) and must not be edited: they
project every record into exactly the fields the engine reads, in the order it reads them. Edit
them and the browser no longer matches the Python engine.

The macros handle the three shapes in which Event Hub data arrives: one record per event, a
record under `body` (the add-on's split records), and a whole `{"records": [...]}` message per
event.

## 4. Permissions

* **The app.** `metadata/default.meta` makes the views and macros readable by every role that
  can see the app and writable by `admin` and `sc_admin`. Nothing is exported to other apps. To
  limit who sees webprint, change the app's permissions in *Apps > Manage Apps > webprint >
  Permissions*.
* **The analyst's role** needs: the `search` capability; read access to the index in
  `webprint_index` (*Settings > Roles > Indexes*); a search time window that covers the baseline
  you want (for example two weeks: `srchTimeWin` 0 or larger than 1209600). The search disk
  quota and concurrent-search limit are read at run time (section 5, "Large baselines") and the
  app stays inside them: Splunk's default user quota (100 MB, 3 searches) works, with two
  searches at a time; even a role with 1 search and 20 MB builds (one search at a time; docker
  step J5c). The `rtsearch` and
  `schedule_search` capabilities are not needed. Reading the user's own role needs no extra
  capability; other roles' quotas are never read.
* **What leaves Splunk.** Only the projected fields: client IP, host, route, method, status,
  user agent, sizes and times, WAF and API Management fields, and the identity, device and
  resource fields of the optional sources. Request bodies, the Cookie header and every request
  header other than User-Agent, X-Forwarded-For, X-Azure-Ref and Referer are not projected.
  Some projected fields still carry sensitive values **as Azure logged them**, and these reach
  the analyst's browser memory before the engine redacts them:
  * the full request URI with its query string (`requestUri`, App Service `CsUriQuery`), and
    the full Referer;
  * the WAF `matchVariableValue` of every rule match. Azure logs the matched part of the
    request there, which can be a cookie value, a POST parameter (a password, for example) or a
    request header value (for example `Authorization`).

  The engine's parser redacts these in memory as it reads each row (query values replaced,
  WAF values of cookie, body and secret-looking variables replaced by `***`, the rest cut to
  64 characters); only redacted values are kept in baselines, results, exports and browser
  storage. The raw values are briefly in the tab's memory, and in each search job's results
  on the search head until the app deletes the job after reading it (every slice is a search
  job from 0.1.8; jobs are deleted on success, failure and Cancel, and otherwise expire after
  10 minutes without use). Treat access to the app
  like access to the index itself. The browser stores results under a folder per Splunk user,
  in the browser profile's own storage. The app makes no network call except to your Splunk
  site, and calls no AI service.

## 5. Using it

Open **Webprint** from the app bar. The page starts the engine, checks what the browser can do
and chooses a compute path (section 6). Then, in **Data**:

1. **Baseline.** Choose a window of normal traffic (one to four weeks) and press **Plan** to see
   how many records it holds, the Row budget, your Splunk quota and the sample it would take,
   then **Build**. A window that fits the Row budget (default 1 million rows) is used whole; a
   larger one is sampled as whole time blocks within what this tab holds ("Large baselines"
   below); a session running past a block's edge is cut there. The rows are fetched in time
   slices as Splunk search jobs
   sized from your quota, checked for completeness, and analysed as they arrive.
2. **Tune** shows the leave-one-out similarities of the baseline and suggests an OUTLIER
   threshold; **Apply suggested threshold** uses it.
3. **Analyse** a live window (default: the last whole hour). Tick **learn** to add the window to
   the baseline afterwards. Keep one live window under about 750 000 requests (PERFORMANCE.md
   "Sizing"); a larger one opens the dialog below ("Large windows").
4. Optional: drop the engine config JSON (the file `webprint --config` reads) on the Data view,
   or edit it in **Settings**, to set your allow-lists (Front Door backends, APIM VIPs, known
   scanners, trusted proxies), sensitive routes, threat-intel CIDRs and extra-source mappings.
5. **Export and import.** The Source card exports the open run as *Report JSON*, *Results
   JSONL* or *CSV*, and each row of **Runs** has an *Export* button (report JSON; a run released
   to free memory and not kept in storage has none). Dropping an exported report on the same card
   reopens it read-only. Baselines export from the Baseline card as a state archive.
6. **IP allow-list.** A `.csv`, `.txt` or `.json` file whose name contains *allowlist* or
   *whitelist* (for example `whitelist.csv`) dropped on **Data** opens the allow-list import
   preview; nothing changes until you press Apply. See "IP allow-list" below.

### Large windows

A browser tab has about 4 GB of memory for the page and all its workers, and a tab that runs out
dies with everything in it. So before it fetches anything, **Analyse** estimates the memory the
window needs (it counts the rows first) and, when the window is over 750 000 live rows or over
what this machine can give the tab, it stops and shows a dialog instead:

| Choice | What it does | When to use it |
|---|---|---|
| **Shorten the window** | the newest hours, or the first hours, that fit | you only need part of the window |
| **Analyse one IP** | a targeted run: one address or range against the whole window | you are following one client |
| **Split into N consecutive runs** | consecutive windows that each fit, one after the other; learning is off; sessions that cross a boundary are cut in two; earlier parts are kept in this browser's storage (or each report is downloaded, which is forced when there is no storage) | you need every session, and can read the parts one by one |
| **Sample whole time blocks** | whole time blocks of the window within the row budget; the report says it is sampled (a banner on every view) and the Python command for the same blocks is shown | a quick look at a window too large for one tab; never chosen for you |
| **Analyse without per-session detail** | no `results` in the report and three neighbours per session | only the kept detail does not fit |
| **Run it in the CLI** | the command for the same window (`python -m webprint.ir run ...`), to run on a machine with more memory | you need the whole window as one report |
| **Run anyway** | after typing "run anyway" | you know the estimate is too high for your data |

### Large baselines (0.1.8)

A week of a busy estate holds tens of millions of records; one tab holds about 1.4 million at a
2 GB memory budget. **Plan** and **Build** check the baseline against the memory model before
anything is fetched:

* **Fits**: the whole window, exactly as before (same report, byte for byte).
* **Does not fit**: a sample of whole UTC time blocks (12 h down to 15 min), picked round-robin
  over the 14 weekday x half-day periods. The default Row budget is raised just enough to reach
  the minimum, up to the maximum shown under the Row budget field; a typed budget is kept within
  [100 000, maximum]. Only the chosen blocks' records leave Splunk.
* **Below the minimum** (*Settings > Baseline sample minimum*, default 2 %, 1-100 %; 100 % turns
  sampling off): refused before any search, with *Use the newest N days*, *Lower the minimum*
  (this page only), *Raise the Row budget* and *Memory settings*.
* **Marked everywhere**: *Sampled N %* on the Data card, a header pill on every view (its popover
  has the blocks, the exact share, the periods covered and the caveats), a fixed banner line,
  the job summary, `report.sampling.baseline`, the LLM prompt, the KQL header and the CSV and
  PNG export names (`.sampled-2.2pct.csv`). *Append* is disabled on a sampled baseline. The
  *Python* disclosure gives `ir fetch` and `ir run --baseline-window ... --baseline-sampled ...`
  for the same baseline.
* **Quota and failures**: the quota comes from `authentication/current-context`,
  `authorization/roles/<role>` and the user's own `search/jobs`; when a role cannot be read,
  Splunk's defaults apply (admin 10 000 MB and 50 searches, otherwise 100 MB and 3 searches).
  Slices and searches at a time are sized from it. 408, 429, 502-504, stalled pages and dropped
  connections are retried (shared back-off, Retry-After honoured, a page resumes at its first
  missing row, a lost dispatch finds its job); a truncated or finalized job is split and fetched
  again; every job is deleted at the end.
* **Progress**: "Slice 7 of 18 · 412,000 of about 1,046,000 rows · 236 MB", the time left and
  rate below, and in Details the searches running, the quota, waits, retries and split slices.

![The Baseline card with a sampled baseline](app/screenshot-data-baseline-sampled.png)

![The refusal card below the minimum](app/screenshot-data-baseline-refused.png)

![The job panel while a sampled baseline is fetched](app/screenshot-job-panel-baseline.png)

![The Sampled pill and its popover on Overview](app/screenshot-sampled-badge.png)

![Settings: Baseline sample minimum](app/screenshot-settings-sample-min.png)

### While a run goes on

While a run goes on, a watchdog stops it ("Stopped before running out of memory during ...")
when it grows past the estimate, and the job panel says so; nothing is lost but that run. Before
each Analyse the earlier runs are moved to this browser's storage (listed as "stored", read back
when opened) or, without storage, released ("released"; export the runs you want to keep). The
large views draw at most 50 000 points or 20 000 graph nodes and say "n of N shown" (every
anomaly is always drawn); exports and counts always hold everything. A report file over 400 MB of
JSON is too large to open in a tab: open it with the CLI. PERFORMANCE.md "Sizing guidance" has
the window sizes each machine handles.

Then read the results:

| View | Shows |
|---|---|
| **Overview** | sessions, anomalies by type, likely malicious, clusters, campaigns, emerging archetypes; the similarity histogram with the thresholds; sessions over time; top entities by risk; signals by entity |
| **Anomalies** | a virtual table of every flagged session (filters by type, verdict, entity kind, pattern, campaign, text) and the session panel: verdict and risk factors, ATT&CK and catalogue ids, recommended actions, signals, fingerprint, edges, neighbours, matched patterns, timing, motifs, stages, **Open raw events in Search**, and **Copy LLM prompt** (the exact system and user prompt the Python Claude analyst would send, to paste into an LLM you are allowed to use) |
| **Patterns** | the 29-pattern library with counts and explanations; the **archetype map** (PCA of every session vector, drawn with WebGL2 in a worker); emerging, vanished and drift; shared and novel request motifs |
| **Campaigns** | the campaign timeline across days, networks and extra-source events; for a selected campaign, the **kill chain** stage by stage with the evidence and how each event was joined |
| **Threat IPs** | one row per client address of the run (below): tiles with changes against the previous half day or day, per-hour or per-day series, the top-IP table, attack types with MITRE ATT&CK ids, the outcome per attack type, targeted assets and Azure resources, engagement |
| **Assets** | for each Azure resource on the request path (Front Door, the WAF on each profile, API Management, App Service), which risky addresses and campaigns engaged it and how far they got: Seen, Denied or Got through (below) |
| **Graph** | clients, sessions, routes, hosts, campaigns and clusters as a WebGL network (ForceAtlas2 layout in a worker); scopes Flagged entities, All sessions, one entity, campaign or cluster; **filters** (verdict, min risk 0-10, type, attack tier, execution, outcome, AI, CISA, pattern, signal, campaign, cluster, seen before, Splunk context, Azure resource, layer, entity kind, a time range) with presets, that hide or dim the rest without moving it, or *Lay out filtered set*; a polite "Showing n of N nodes" status line; Find; a Table view (always available, the default under forced colours and without WebGL2) with CSV; **Save image (PNG)**: the graph as drawn (camera, filters, labels) at 2560 px, 3840 px (4K) or 7680 px (8K) on the longest side, capped by the GPU, with a caption line (run, "n of N", export time), saved locally; **Fit** resets the camera; the state in a validated `#graph?...` link |
| **Investigate** | everything the open run knows about one IP, a range, an entity id or a text (below) |
| *(every view)* | the two-axis classification: attack confidence (tier, basis, outcome) and execution (interactive, scripted, adaptive automation; AI tooling only from host telemetry; *unknown* with its reason). Overview has the attack-by-execution matrix, whose cells filter Anomalies, and the telemetry completeness; execution never changes a score or verdict |
| **Settings** | the capability table and compute ladder with benchmark times, rung override, storage, memory ledger, the Edge JIT probe, the engine configuration, and the **IP allow-list** (entries with reason, expiry and findings hidden; add, edit, remove; Import... with a preview, Merge or Replace; Export CSV, text or JSON; below) |

![Graph: the Likely malicious preset with Dim, "Highlighting 293 of 1,027 nodes"](app/screenshot-graph-filters.png)

![Graph: the Table view of the filtered nodes](app/screenshot-graph-table.png)


### Assets

**Assets** answers "which risky addresses reached which Azure resource, and how far did they
get?" from `report.assets` (DESIGN.md 27). Rows are the resources in request-path order, with
IPs, thin-only IPs, anomalous IPs, % blocked (a dash on backends and on the WAF row: blocking
happens at Front Door / WAF), % 401/403, addresses answered 2xx/3xx after a block, distinct paths
and a risk relative to the run's addresses (below a window of about 1,630 px the strip drops
thin-only IPs, % 401/403 and paths so the heatmap keeps room); names link to the Azure portal
for strict resource ids. Columns are the riskiest addresses and campaigns (Threat IPs risk first); every column is
shown by default and **Anomalous or CISA IPs only** (unchecked when a run opens) narrows them. A cell's outline and fill say the worst outcome at fixed
lightness (grey Seen, amber Denied, red hatched Got through), its inner square the volume
(requests, distinct paths or WAF blocks, log steps), and its glyphs 2xx/3xx after a block (▲), a
CISA indicator (◆, or ◇ when it is not a through reason; a cell whose only reason is the indicator reads "IOC reached (CISA)") and over 10% 5xx (a bottom tick). Cells under 16 px show one glyph, in the legend's order. The legend is one line of short keys; **What do the colours mean?** opens the full
explanations. The heatmap shows as many columns as its width fits (20 px at least) and follows
a resize or a zoom; the scrollbar and "columns a–b of N shown" move the window.
**Other** is exact: the row less every shown column. Sparklines show the anomalous addresses'
requests per hour or day. The **Table** view (the default under forced colours) is a keyboard
grid of the same cells; it scrolls sideways inside its card with the Asset column fixed. Click or Enter pins a cell: **Investigate** the address (or a
campaign's sample addresses) on the cell's hosts only, the **Threat IPs row**, **Open in Azure
portal**; "other" opens Threat IPs filtered to the resource. In a targeted run the bands are
hidden and the notes say what can differ from a full run. A report from before this version
says to re-run. The Table's footer counts the shown columns like the chart's caption
("Columns 1–7 of 54 shown · other at the end"); "other" is named, never counted.

With Splunk context (section 5) an **ES context marks** toggle appears: ● an open ES notable,
○ notables (none open, or open status unknown) and **TI** a threat intel match (scored when it fed WEB-031) after the
address labels, and "K0015 ×40 · 3●" on a campaign with members that have open notables. The
marks are display only, in the accent colour; cells keep their outcome colour. They are on by
default unless more than 30 % of the visible address columns would be marked, and the choice is
kept in the address (`#assets?es=1`). The Table view says the same in words in the column header
and in every cell's name, and the pinned detail adds the ES compact line. Without context, or
for an address that was not looked up or whose lookup failed, there is no mark and no "0".

![Assets on the full run of the docker estate (dark theme)](app/screenshot-asset-engagement.png)

![Assets: the Table view with a pinned cell](app/screenshot-asset-detail.png)

### Threat IPs

**Threat IPs** answers "which client addresses attacked us in this window, how hard, with what,
against which assets, and did the WAF stop them?" from the run's own records only (the baseline
answers just "was this address or its network seen before"; there is no history across runs and
no threat intelligence). The client address is the one the trust rules resolved (a spoofed
X-Forwarded-For value never gets a row).

* **Tiles**: unique IPs, likely malicious, new against the baseline, requests (each with the
  change between the window's two halves when it lies inside one UTC day, or against the
  previous day, as an arrow and a number; none in a targeted run), the WAF-blocked share,
  malicious IPs blocked (x/y), the median time to block (over the blocked likely-malicious
  addresses; the tile says how many were never blocked) and to detect, and the
  requests answered 2xx/3xx after the address was first blocked (status-inferred, not proof
  of success). Likely malicious, New and 2xx/3xx after a block filter the table.
* **Over the window**: unique IPs, likely-malicious IPs and requests per hour (a window of up to
  two UTC days) or per day, with the compared ranges shaded.
* **Top IPs**: every anomalous address (up to 2 000) and the top 500 others by requests; the rest
  is summed and the page says how many. Filter by All, Anomalous, Likely malicious, New, 2xx/3xx
  after a block, Direct to origin, or a text (address, pattern, MITRE id, host, campaign);
  click a column to sort. A row (click or Enter) opens **Investigate** on the address, which then
  shows a **Metrics** card with the address's row.
* **Attack types (MITRE ATT&CK)** (a bar filters the table), **Outcome by attack type** (blocked,
  failed, answered 2xx/3xx: status-inferred), **Targeted assets** (hosts, APIs, sites, origins, Defender devices) and
  **Azure resources targeted**: per Front Door profile, API Management service and App Service
  site (a request through Front Door counts for the profile and for the API or site behind it;
  WAF records count under their Front Door profile; the IPs column counts every address with a
  session, listed or not), with subscription and resource-group
  filters that also narrow the table, and an **Open in Azure portal** link for ids of the strict
  `/subscriptions/<guid>/resourceGroups/<name>/providers/<ns>/<type>/<name>` form.
* **Time lapse**: the *Time lapse* button of a row (also a card in Investigate and a button in
  the Graph's node panel) opens a drawer that plays the address's activity bucket by bucket from
  `report.ips.rows[].timeline`: requests by status with the blocked line, WAF actions, its
  sessions in lanes of attack tier (signals) with the outcome, its events (first malicious
  request, detection, first block, CISA, the campaign's kill-chain stages, ES notables) and its
  Azure resources. Keyboard playback (Step back, Play/Pause, Step forward, a scrubber that reads
  out the bucket), a coarser bucket size, and a Table of every bucket with Download CSV. It is a
  modal dialog: Tab stays inside, Esc closes it and returns focus. The link `#ips?tl=<ip>` takes
  only one exact, valid address. Reduced motion slows the ticks and drops the animation; forced
  colours open the table first. An address past the report's 40 000-point cap, or a report from
  before this version, gets a lower bound from its sessions, marked "≥", with a note.
* **Engagement**: how long the addresses stayed, returning against new, spray against focused
  (spray: at least 50 distinct paths and either 10 paths a minute or 3 hosts), and how many
  requests were attributed through a trusted forwarded-for header.

Every chart has a **Show as table** view. Notes under the tiles say when the WAF, sign-in or
Defender logs are missing, when the WAF ran in detection mode, how many low-volume addresses were
counted but not listed, and, in a targeted run, that the totals cover the targeted addresses only.
A report from before this version opens with "This report predates Threat IPs".

Not included, by design: history across runs (each run stands alone), threat intelligence or
reputation, response and ticket metrics (Enterprise Security, SOAR), and outbound traffic. Geo and
ASN appear only when a MaxMind database is configured.

![Threat IPs on the full run of the docker estate](app/screenshot-threat-ips.png)

![The Metrics card of 203.0.113.150 in Investigate](app/screenshot-ip-metrics.png)

![The time lapse drawer of 203.0.113.150 over Threat IPs](app/screenshot-threat-ips-timelapse.png)

![The time lapse card of 203.0.113.150 in Investigate](app/screenshot-ip-timelapse.png)

![The time lapse card in its Table view](app/screenshot-ip-timelapse-table.png)

**High fidelity.** *High fidelity* in the Show control keeps the addresses with at least two
independent strong evidence families (DESIGN.md 30): **listed** (a CISA hit on the connecting
address or a JA4 fingerprint, or threat intelligence: the static threat list, WEB-031, Splunk
`ip_intel`, ES threat activity), **telemetry** (an outcome confirmed by host telemetry on one of
the address's own sessions) and **web** (high-tier attack signals that are not client claims,
verdict likely malicious). CISA hits in client-written categories (user agent, string, query,
...) never count as a listing, a full kill chain alone is context, and the AI state is never a
selection criterion. The note says how many listed addresses qualify and how many have one
family; the **Why** column shows the families (reasons in the cell title and under *Why each
address qualifies*). Allow-listed addresses without a conflict stay hidden. The **AI fidelity**
column shows each address's AI state and how many reaction-to-failures signals fired; the
Investigate **AI fidelity** card has the full reason list (fired, not fired or contradicted,
missing data, ceiling, next step), and the Anomalies session panel shows the session's
*Reaction to failures* lines. They are observed client behaviour, not proof of AI involvement:
on an adaptive session the pattern alone gives *AI assistance suspected* at low, shown as "AI
assistance suspected (low, behaviour only)", and it raises a corroborated one from low to
medium; medium always needs an external corroborator, and nothing goes above medium from web
logs.

Three exports. Each is a file download; the app writes nothing to Splunk:

* **CSV**: every qualifying address with its families, reasons, verdict, tier, risk, times,
  campaigns, allow-list mark, AI state (information only) and whether it is on the IP list.
* **IP list (.txt)**: one address a line, ready for a firewall or a Front Door custom rule. It
  leaves out non-global, trusted, allow-listed (even in conflict), shared-egress and shared (NAT)
  addresses.
* **Splunk lookup (.csv)**, `webprint_hifi_ips.csv`. To use it:
  1. *Settings > Lookups > Lookup table files > New Lookup Table File*, app **webprint** (or
     your search app), upload the file, destination name `webprint_hifi_ips.csv`;
  2. set its permissions (the app or global) so your searches can read it;
  3. search with it, for example:

     ```
     `webprint_index` `webprint_sourcetype`
     | spath output=client_ip path=properties.clientIp
     | lookup webprint_hifi_ips.csv ip AS client_ip OUTPUT webprint_reason webprint_families
     | where isnotnull(webprint_reason)
     | stats count BY client_ip webprint_families webprint_reason
     ```

     or `| inputlookup webprint_hifi_ips.csv`. `webprint_first_seen` and `webprint_last_seen`
     are epoch seconds (`| eval first=strftime(webprint_first_seen, "%F %T")`).

  Do not register the lookup as an Enterprise Security threat-intelligence source: the next run
  would read it back as a listing and the family would be circular.

![Threat IPs with the High fidelity preset: 203.0.113.150 with telemetry and web](app/screenshot-threat-ips-high-fidelity.png)

![Investigate: the AI fidelity card of 198.51.100.160](app/screenshot-investigate-ai-fidelity.png)

![Anomalies: Reaction to failures in the ARTEX session's panel](app/screenshot-anomalies-reaction.png)

![The High fidelity preset in the dark theme](app/screenshot-threat-ips-high-fidelity-dark.png)

### CISA ARTEX indicators

The app carries CISA's Sigma rule 261455 r1v1 for the ARTEX framework (TLP:CLEAR) as a compiled
table of 454 indicators (`c261455`). The search computes each record's indicator ids in Splunk
(macros `webprint_cisa_web` and `webprint_cisa_extras`, IR slot `f29`, before anything leaves the
search head; only ids travel to the browser); the browser engine adds the address roles
(attributed, claimed, shared egress) and the strength (strong, medium, weak). Where it shows:

* **Anomalies**: a *CISA IOC* filter and column; the session panel's **CISA ARTEX indicators**
  section (id linked to the rule on github.com/cisagov, list, category, value as text,
  confidence, sources).
* **Threat IPs**: the **CISA ARTEX indicator** tile (click to filter), a second control to narrow by
  strength or role, a CISA column, totals by category; **Investigate** and **Campaigns** carry the
  same badge.
* **Settings > Detection rules: CISA indicators**: provenance (rule id, TLP, author, dates, rule
  file sha256, table digest), coverage by source, what these logs cannot show, the run's status
  (`on`, `off`, `partial`), the `cisa_authorized` and `cisa_suppress` entries, and the switch for
  the next analysis. Off also runs the `_nocisa` searches, which skip the CISA macros in Splunk.

Weak hits (the bare word "ARTEX", `zammad`, a role on a shared address) never make an anomaly on
their own; medium ones are capped at risk 6 without corroboration. Silence a benign id with
`cisa_suppress` and mark an approved test with `cisa_authorized` (config JSON, Settings). The
fields matched, false-positive guidance, the not-observable list and how to import a newer rule
are in the repository README, "CISA ARTEX indicators". The CISA macros add about a third to the web
IR search time on the docker estate (PERFORMANCE.md, "CISA ARTEX indicators").

### Application Gateway, ARTEX marks and KQL (0.1.7)

* **Application Gateway** access and firewall logs (`ApplicationGatewayAccessLog`,
  `ApplicationGatewayFirewallLog`, or the Log Analytics tables `AGWAccessLogs` and
  `AGWFirewallLogs`) are read by the same web search, with no setting. The Overview's *Source
  coverage* gives the join rate, the WAF mode mix ("Detection: matches were not blocked") and the
  whole-seconds note; a Detection-mode match is never counted as a block.
* **Workers** (tab after Campaigns): ARTEX-style worker IDs, loot names and self-naming tokens,
  each a *lead* or *strong lead* with its reasons, and never attribution; an address on the IP
  allow-list or in `cisa_authorized` moves its marks to *Authorised testing*; Investigate takes
  `worker:i314` and `name:artex_drop`. The ARTEX marks sit next to the CISA indicators, which are
  rule-based and can raise a score; marks never do.
* **AKS audit and DNS query logs** are marks-only sources and are **off by default**: *Settings >
  Fetch AKS audit and DNS query logs for ARTEX marks* turns them on for the next fetch (the search
  has to scan their volume). Off, Source coverage says "not in this run (off in Settings)".
* **Traffic features**: Threat IPs columns UA, Params (HPP), Header set and ARTEX, the *UA
  rotation* and *ARTEX marks* filters, and the Overview's Traffic features card. They are
  descriptive and change no score.
* **KQL**: Threat IPs → *Export* → *KQL hunting queries (.kql)*, the High-fidelity bar, or
  *KQL for these workers* download hunting queries for Microsoft Sentinel / Log Analytics. The
  file equals `webprint kql --report` with the same options; nothing is sent anywhere, and only
  the look-back and table choice are remembered.
* The **second demo** (Data tab, *Run the AGW + ARTEX demo*) shows all of it on a synthetic
  Application Gateway estate.
* Sources: Renzon Cruz, "ARTEX workers leave their ID on your machines" (24 Dec 2026) and
  "ARTEX leaves its name in your logs" (25 Dec 2026); Wiz, "Inside Agentic Offensive Frameworks:
  Intent IDs" (25 Nov 2026). The code, patterns and queries are webprint's own; nothing is
  copied. The research dataset AIR-DS-2026-001 by Renzon Cruz (Hugging Face
  `r3nzsec/air-ds-2026-001-artex-mizan-chain`, CC BY-NC 4.0, gated) is an external evaluation
  source you obtain yourself (`webprint eval-dataset`); nothing from it is in this package.

![The Workers view on the AGW + ARTEX demo](app/screenshot-workers.png)

### Search and investigate one IP

The search box in the header (press `/` anywhere, **Enter** to search, **Escape** to clear) takes
an IP address (`203.0.113.150`, `2001:db8::1`), a range (`203.0.113.0/24`, at least /8 or /32),
an entity id (`ip:`, `net:`, `key:`, `user:`, `origin:`) or a text. A bad address gets an inline
message under the box. **Investigate** then shows, with no new computation:

* a summary: the network (/24 or /64), ASN and country when an MMDB is configured, first and last
  seen, sessions and requests, anomalies, the worst verdict and risk, patterns, campaigns and
  signals;
* every session of the address, anomalous or not, and of its network (scope "same network"), in
  a virtual table that opens the session panel;
* the network context (the other addresses of the /24 and the `net:` entities that cover it), the
  kill chain of its campaigns, and the most similar baseline sessions of other entities;
* **Show in graph** (Graph, scope One entity), **Open raw events in Search** (the base macro and
  the address's `TERM` prefilter over the run's window plus an hour each side) and **Analyse this
  IP over a longer window**.

Entity ids in the anomalies table, the session panel and the graph's node panel have a small
magnifier that opens Investigate on them.

### Analyse one IP (targeted run)

**Data → Analyse one IP** scores only one address or range (up to 16, comma separated; at least
/16 or /48) against the baseline over any window. Only the target's web rows are fetched from
Splunk, so the web part of a week costs about what an hour of the whole estate does. The extra
sources (Entra sign-ins and audit, Defender, Key Vault, Graph) are fetched whole for the window,
because they join by device and identity rather than by IP; on a tenant with heavy Graph or Key
Vault logging they can be most of the cost. **Estimate** counts both first: the target's web rows
and the window's extra-source events. An IPv6 target has no raw-term prefilter (one address has
many spellings in a log), so its web search reads every web event of the window. An IPv4-mapped
address (`::ffff:a.b.c.d`) is refused: enter the IPv4 address. The run opens on Investigate, and every view shows a
banner: *Targeted run: <ip> ... Clusters, campaigns across clients and emerging/vanished are not
evaluated in targeted mode*. Per-session results (outliers, patterns, signals, fingerprints,
neighbours, kill chains) are complete; campaigns, motifs and popularity are computed from the
target and the baseline only (DESIGN.md 22.6). A targeted run never learns, so **learn** is
disabled. The report is byte-identical to `python -m webprint.ir run --target-ip`.

**Use baseline.** The card's **Use baseline** box is checked when a baseline is loaded. Untick it,
or start with no baseline at all (a saved baseline counts only once it is loaded), and the address
is analysed from the window alone, with the current settings (Front Door, trusted proxies) rather
than a baseline's tuned ones. Nothing is compared with past behaviour: there is no outlier score,
no "seen before" and no novelty, campaigns come from this run only, and only sessions that match
a pattern are flagged, so **0 flagged is possible**; every session is still listed in Investigate.
The banner adds *No baseline: nothing was compared with past behaviour* with the list of what is
not available, Threat IPs shows *not compared* in the Baseline column and on the *New vs
baseline* tile, and nothing is ever called "new". The report has `target.baseline: "none"` and is
byte-identical to `python -m webprint.ir run --no-baseline --target-ip`.

In the docker end-to-end test (section 13) the targeted run of `203.0.113.150` over the live day
fetches 3 253 of the day's 56 185 rows and takes about 1.1 s against 14 s for the whole day
(PERFORMANCE.md "Targeted runs").

![Search: 198.51.100.160 on the full run](app/screenshot-search.png)

![A targeted run of 203.0.113.150 open in Investigate](app/screenshot-investigate-target.png)

![Data: Analyse one IP](app/screenshot-data-target.png)

![Anomalies](app/screenshot-anomalies.png)

![Kill chain](app/screenshot-campaigns-kill-chain.png)

### IP allow-list

The IP allow-list holds addresses you trust (a contracted scanner, a partner NAT range, a
monitoring service), each with a **reason** and an optional **expiry**. Allow-listed addresses
are still analysed and shown with their true scores, marked *Allow-listed*; their findings are
left out of the verdict tiles, the Threat IPs ranking and the counts, and are hidden by default
in Threat IPs, Anomalies, Overview (its charts) and Graph (the anomalies and all scopes), with
a note ("N allow-listed addresses not counted"). *Show allow-listed*, on each of those pages,
brings them back, greyed and sorted last.

* **Never hidden: conflicts.** An allow-listed address that hits a CISA indicator, threat
  intelligence (including the Splunk context feed) or a full kill chain stays visible and is
  listed in a conflict banner with what it hits (CISA, threat intel, kill chain); the entry's
  reason is shown in Investigate and in the Settings card's conflict list. Campaigns are never hidden; they get an
  "N members allow-listed" badge.
* **Add one.** On **Threat IPs** (the Allow-list column) or in **Investigate**, *Allow-list this
  IP* asks for the exact address or its /24 (/64 for IPv6), a reason (required) and an expiry
  (none, 30 or 90 days, or a date), and previews what it would hide, or says that it would be a
  conflict instead. *Remove* takes it off again. **Settings > IP allow-list** has the whole
  list: add, edit, remove, clear.
* **Import.** **Settings > IP allow-list > Import...** (a file) or **Paste...**, or drop the file
  on **Data**. The preview shows the errors per line (Apply stays disabled until there are none),
  the warnings, and what would be added, changed and removed; choose **Merge** (add to the list)
  or **Replace** (the file becomes the list). Files are checked strictly: at most 1 MiB, 20 000
  lines and 10 000 entries, UTF-8; exact IPv4 or IPv6 addresses or ranges of at least /16
  (IPv4) or /48 (IPv6) with no host bits; ranges wider than /24 or /64 need a confirmation.
* **Export.** CSV, text or JSON, the same bytes as `webprint allowlist export` on the command
  line, so one file moves between the app, the CLI and other tabs or colleagues. CSV cells that
  a spreadsheet would read as a formula are escaped with a leading `'`.
* **Formats.**

  ```
  ip,reason,expires
  203.0.113.7,Contracted pentest,2027-01-31
  198.51.100.0/24,Partner NAT range,
  2001:db8:10::/48,"Monitoring, EU",2027-06-30T00:00:00Z
  ```

  Text: one entry per line, `203.0.113.7 expires=2027-01-31 # Contracted pentest`, with `#`
  comments. JSON: `{"version": 1, "entries": [{"ip": "203.0.113.7", "reason": "...",
  "expires": "2027-01-31"}]}`. An expiry is a UTC date (the end of that day) or
  `YYYY-MM-DDTHH:MM:SSZ`, and it is checked against the run's window end, never the clock, so
  a report re-opened later reads the same.
* **Where it is kept.** In this browser's engine storage for your user (OPFS; in memory for the
  tab when there is none, which the card says), never in `localStorage`, never sent to Splunk or
  anywhere else, and not written into progress messages. A save applies to every run open in the
  tab; an imported report keeps the marks it was saved with. Removing every entry gives back the
  exact report of a run without a list; with an empty list nothing changes (the demo's checksums
  are the same).
* **Not the config allow-lists.** `allow_cidrs` in the engine configuration means *never
  analyse* (monitors, probes) and `known_scanners` caps the score; the IP allow-list keeps the
  analysis and the score and hides only the findings, with a reason. DESIGN.md section 27 has
  the design; the top-level README section I the command line.

These four come from the demo run in the browser harness (`node build.mjs --harness`, then
`node test/browser/shots_allowlist.cjs`; 1400x1000 at device scale 2), not the docker run:

![Settings: the IP allow-list card with four entries and the conflict of the open run](app/screenshot-allowlist-settings.png)

![The import preview of whitelist.csv: counts, the broad warning, Merge or Replace](app/screenshot-allowlist-import.png)

![Threat IPs with Show allow-listed on: 198.51.100.23 greyed and marked Allow-listed](app/screenshot-allowlist-threat-ips.png)

![Overview: the conflict banner of the allow-listed CISA address 203.0.113.150](app/screenshot-allowlist-conflict.png)

### Splunk context (Enterprise Security)

Inside Splunk Web the app can add what Enterprise Security already knows about the addresses a
run lists in Threat IPs: the notables that mention them, the ES risk index, ES threat matches,
and the ES threat-intel collection of IP indicators (the KV store lookup named ip_intel). It is
**off by default**: turn it on in **Settings → Splunk context** (*Use Splunk context*), then
**Check now** to see what your role can read. Nothing is installed and the app declares no
dependency on ES; on a site without ES every source reads *not available* with its reason.

* **Only threat intel is scored.** With the default *feed* mode the ip_intel entries that pass
  the guard below are added to the run's `threat_ips` list for that run only, so WEB-031 fires
  on them exactly as on the static list (verdict cells carry a small **TI** tag). Notables, risk
  and threat matches are **display only**: they never change a score, a verdict or a baseline.
  *Display* mode shows the TI entries without feeding them; *off* skips the lookup.
* **What you see.** Threat IPs gains one *Splunk context* tile (in ES notables / open; likely
  malicious with no ES notable in the look-back, with TI-only rows hidden by default; ES closed
  but webprint disagrees), an *ES context (not scored)* column, an ES filter and a gap list. The
  Investigate panel of an address lists its notables (rule, side, status class, link to
  Incident Review on this Splunk site), risk and threat matches. A source the role cannot read
  shows "–" with the reason (*not available*, *no access*, *lookup failed*): **never 0**.
* **Searches it runs** (all as you, on this search head, in this browser):
  * a few REST probes: the ES app, the notable macro (and its expansion through
    `search/parser`), the ip_intel lookup definition and its sharing, index access, and a
    count of the ip_intel rows;
  * before the analysis (feed mode only), one pre-pass over ip_intel: the exact listings of the
    run's addresses (read through the lookup's CIDR match when it has one) and every range
    entry;
  * after the analysis, chunked searches (250 addresses each, two at a time, sharing the IR
    search limit) over the notable macro, the risk index and, when turned on, the
    threat_activity index, for the scope addresses (at most 2 500; private addresses only when
    *Look up private addresses* is on) over the look-back (default 90 days).

  Only addresses that pass strict validation (one canonical IPv4 or IPv6 text, or a CIDR with
  its host bits cleared) are written into SPL; anything else is dropped before a search is
  built, and every search is checked against a fixed shape and a length limit.
* **Minimum role.** The `search` and `rest_properties_get` capabilities; read access to the
  notable, risk and threat_activity indexes; read on the globally exported notable macro and
  on the ip_intel lookup definition and collection (KV store read). On Splunk Cloud the `user`
  role often searches `*` already, so it may see more than you expect. A role whose search
  window is shorter than the look-back gets a partial result marked *look-back clamped* with
  the effective start date.
* **Where the addresses appear.** The scope addresses are sent to your own Splunk as SPL text.
  They appear in the `_audit` index and in your search history like any other search. No other
  host is contacted; the data stays inside Splunk and this browser.
* **What is stored.** The run keeps rule names and titles, status labels, the owner **class**
  only (*unassigned*, *you* or *assigned*; never a name), dispositions, event ids, risk rule
  names and the TI keys, descriptions and weights, all sanitised and capped. Splunk strings are
  rendered as text only (never as HTML, never auto-linked) and are treated as data: nothing in a
  notable title or a TI description is ever followed or executed. Redacted log fields are never
  sent anywhere. Settings are stored per user and are included in *Export settings*; *Clear my
  data* removes them and the context cache (15 minutes by default).
* **Exports.** The report export has an *Include ES context* box, off by default: without it
  the exported JSON has no `context` and no per-row context. Context reflects the exporter's ES
  access. The status chip on Threat IPs can download the raw context input (*Download context
  input*), which holds the scope addresses and rule names; `python -m webprint.ir run
  --context-input FILE` reproduces the same report byte for byte (PARITY.md).
* **The blast-radius guard** (on by default). An ip_intel range is fed only if its prefix is at
  least /16 (IPv4) or /32 (IPv6), its weight is at least 1, it is not disabled or expired and it
  is a global address range. A range that matches more than max(256, 1 %) of the window's
  addresses is dropped; if the addresses matched only by ranges are 500 or more and over 5 % of
  the window, no range is fed at all (the Settings card and the TI note list the offending
  entries). Exact listings are always fed; addresses seen only in X-Forwarded-For are capped at
  2 000. On the docker estate the 30 seeded /24 ranges cover 898 of 14 567 window addresses, so
  the guard drops them all, as intended.
* **Defaults.** Off; feed mode; notables and risk on, threat matches off; look-back 90 days;
  notable fields `src, src_ip, dest, dest_ip, risk_object, threat_object`; rules named
  `webprint*` excluded; 2 500 addresses; 250 per search; 2 searches at once; cache 900 s;
  targeted runs search the target only.

The context is fetched after the report is final, so turning it on never changes a report's
assets, sessions or anomalies except through WEB-031 on fed TI entries.

![Threat IPs with Splunk context](app/screenshot-context-threat-ips.png)

![The ES context of one address in Investigate](app/screenshot-context-ip-panel.png)

![Settings: the Splunk context card](app/screenshot-context-settings.png)

![Assets with the ES context marks](app/screenshot-context-asset-marks.png)

## 6. The capability ladder

At start-up the engine worker detects the browser's capabilities and, unless a rung is forced,
times a short benchmark (20 000 rows, 256 queries) on each available rung. Every rung must first
return the reference result exactly; the fastest correct one is used and remembered per browser
(keyed by the capabilities and the app build).

| Rung | How it scores | Needs |
|---|---|---|
| **WebGPU** | similarity tiles and top-k candidates on the GPU, then an exact CPU re-score of the candidates in float64; a query whose float32 error bound could change the answer is re-run on the CPU | HTTPS, a GPU adapter |
| **WASM** | WebAssembly SIMD kernels in a pool of workers (cores - 1, at most 8), vector shards passed as transferable typed arrays | WebAssembly allowed by the page's CSP |
| **JS** | the same kernels in JavaScript typed arrays in the pool | module workers |
| **single worker** | everything in the engine worker | a module worker |
| **page thread** | the last resort, if no worker starts | nothing |

**All rungs return the same numbers** (the Python engine's): the docker run checks the full
report byte for byte on every rung (part 2, section 10). Force a rung with the *Rung override*
in Settings or with `?wp_rung=gpu|wasm|js|single|main` in the page URL; `?wp_pool=0` keeps the
pool off. A lost GPU device mid-analysis drops one rung and repeats only the affected step.

Storage: OPFS with synchronous access handles in the workers when available, else IndexedDB,
else memory. Rows stream from Splunk through `fetch` + `ReadableStream`, are split at row ends
and parsed in batches; gzip inputs go through `DecompressionStream`. Long loops yield with
`scheduler.yield()`, tables are virtualised, and the archetype map and graph layout run on
OffscreenCanvas / WebGL2 in a render worker.

## 7. Microsoft Edge: admin guidance

* **Enhanced security mode (ESM).** ESM turns off the JavaScript JIT for sites it considers
  unfamiliar, which makes the CPU rungs 5 to 20 times slower. The page times a small loop at
  start-up; when it looks interpreted it shows a banner, and Settings shows the probe result.
  Fix it for your Splunk site with the Edge policy **`JavaScriptJitAllowedForSites`** (for
  example `https://yourstack.splunkcloud.com`), or with the ESM exception list
  (`EnhanceSecurityModeBypassListDomains`; check the name in the Microsoft Edge policy
  reference for your Edge version). Users can also add an exception from the padlock icon,
  *Enhance security for this site: Off*. The results do not change, only the speed.
* **Sleeping tabs and efficiency mode.** Edge freezes background tabs after a while (2 hours by
  default, 5 to 30 minutes with efficiency mode). A frozen tab pauses the engine and its
  workers, and the analysis continues where it stopped when the tab is shown again. A tab Edge
  *discards* to save memory reloads, and an in-memory baseline is lost (section 8). For long
  builds, exempt the Splunk site with the policy **`SleepingTabsBlockedForUrls`** (verify the
  name in the Edge policy reference), or keep the tab in the foreground.
* **Virtual desktops without a GPU.** Edge reports no WebGPU adapter; the WebGPU rung is marked
  unavailable and the benchmark chooses among the CPU rungs. With no WebGL2 either, the graph
  view shows an adjacency table and the archetype map falls back to ECharts.
* **Content Security Policy.** Splunk Web sends no CSP by default. If your proxy adds one, it
  needs at least `script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'`.
  Without `'wasm-unsafe-eval'` the WASM rung is disabled and the JS rung is used (same results).
* **InPrivate windows** have a small storage quota; the app falls back to memory and says so.

## 8. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "webprint could not start" | The browser is older than Edge/Chrome 120, or an extension blocks module workers. Try another profile. The classic view (*Webprint (classic)* in the app bar) loads the same app inside a Simple XML dashboard. |
| Build finds no rows / "no sessions to build a baseline from" | The macros do not match your data: run `` `webprint_base` | stats count by sourcetype `` over the window in Search. Check the role's index access and search time window. |
| An empty slot in *Data > IR diagnostics* | A field spelling the IR search does not recognise. Every slot is matched case-insensitively, also under Log Analytics names; report it with a sample record. Some slots are empty by nature (for extra sources, only one of the eight time columns is set). |
| "the stream ended without the ~end sentinel" or slices retried | A proxy cut a long stream. The app resumes the page at its first missing row, or retries the slice. |
| "Splunk busy" / "waiting for a search slot" in the job panel | Splunk answered 429 or queued the search (your concurrent-search quota, or the search head is busy). The build waits with a growing back-off and continues; nothing to do. |
| "Your Splunk search disk quota (N MB) is used by other searches" | Other searches of your user hold the disk quota. Let them finish or delete them (*Activity > Jobs*), or ask an admin to raise the role's `srchDiskQuota`. |
| "This window needs a sample below the minimum" | The window is too large for this tab at the minimum sample. Use the newest days the card offers, lower the minimum (Settings), or raise the memory budget on a bigger machine. |
| HTTP 401/403 during a build | The Splunk session expired. Log in again and reload; build again. |
| Slow analysis | Settings > Capabilities: ESM (JIT off), plain HTTP, or a VDI without a GPU. See section 7. |
| A reload lost the baseline | Baselines and runs built in the page live in that tab's memory (see Known gaps). Rebuild, or build the baseline with the Python engine and analyse it there. |
| A reinstall did not change anything (Splunk Enterprise) | Same version reinstalled: visit `/en-US/_bump` and press *Bump version*. |
| Results differ from the Python engine | They must not. Compare with `python -m webprint.ir run` on the same rows (fetch them with `python -m webprint.ir fetch ... --inline-macros`), and report the first difference. |

## 9. Known gaps

* **0.1.7 gaps** (repository README, "Known gaps"): Application Gateway whole-second timestamps,
  Application Gateway behind Front Door without Front Door logs (no attacker address), header
  names only where API Management logs them, SMB share names not readable, DNS names only through
  named hits. The SPL projection of the AKS audit log (its `json_object` path) is [unverified]:
  the docker end-to-end run does not cover it yet.

* **Baselines are not saved yet.** The browser engine keeps its baseline and runs in the tab's
  memory; the OPFS/IndexedDB state layer (export/import of the Python state directory) exists in
  the runtime but the engine does not write to it yet. A reload or a discarded tab means a
  rebuild. Building from the same window gives the same baseline.
* **The plan runs in the engine worker.** Parsing, joining and sessionising run in-process in
  the engine worker (exactly as Python's batch plan with one worker); the pool and the GPU do the
  scoring, leave-one-out and cluster linking. On the docker estate (111 556 baseline rows, 55 910
  live rows) a baseline takes about 18 s and an analysis about 14 s on every rung.
* **UMAP** is offered only through the engine and not yet registered; the archetype map uses PCA.
* **Splunk context.** Incident Review links target the ES 7 URL (the ES 8 parameter is unverified, so a *Copy event id* button sits
  beside each link). The context has been tested against a stand-in ES app in docker
  (section 13), not against a live Enterprise Security site.
* **No checkpoint/resume for engine builds.** Jobs and checkpoints are implemented in the
  runtime and tested with synthetic jobs; the engine's build and analyse are not yet split into
  checkpointed steps.

---

# Part 2: Developing

| Path | What |
|---|---|
| `app/webprint/` | The Splunk app tree, packaged as is plus the generated bundles in `appserver/static/pages/`. |
| `app/screenshot-*.png` | Screenshots of every view from the last docker run, and the allow-list ones from the demo harness (not packaged). |
| `ui/src/` | Engine (`engine/`), runtime (`compute/`, `vdb/`, `gpu/`, `wasm/`, `worker/`, `app/`), ingest (`ingest/`), UI (`ui/`), render worker (`render/`). |
| `ui/build.mjs` | Bundles the page script and the worker with esbuild; `--demo` writes the GitHub Pages demo, `--harness` the browser-test page. |
| `ui/package.mjs` | Writes a reproducible `dist/webprint-<version>.spl` and its `.sha256`. |
| `ui/tools/check_package.mjs` | Fast package checks (layout, conf files, scripts, workers, hosts, IPs, notices). |
| `ui/tools/appinspect.sh` | The Splunk AppInspect gate. |
| `docker/` | The HTTPS Splunk end-to-end harness (`run_e2e.sh`, `load.py`, `test_e2e.py`, `ingest_e2e.mjs`, `page_e2e.cjs`). |
| `dist/` | Build outputs (not committed). |

## 10. Build and package

Node 22 or later (the engine reads JSON numbers with `JSON.parse` source text), Python 3.10 or
later for the tests.

```sh
cd splunk/ui
npm ci                      # exact versions from package-lock.json
npm run build               # bundles into app/webprint/appserver/static/pages/
npm run package             # build + dist/webprint-<version>.spl
npm run check               # heuristic package checks
npm run avscan              # antivirus-trigger gate on app/webprint (or: npm run avscan -- file.spl)
npm run gate                # build, package, check, then AppInspect (cloud and private_victoria)
npm run demo                # docs/demo/ for GitHub Pages
npm run release             # raise the app version (patch), then gate
```

* **Releases.** Every release to `main` raises the app version and ships a new package:
  `node tools/bump_version.mjs` (patch by default; `minor`, `major` or an explicit
  `MAJOR.MINOR.PATCH` also work) writes one version to app.conf `[id]` and `[launcher]`,
  app.conf `[install] build` (major * 10000 + minor * 100 + patch, so browsers fetch the new
  static files), `package.json` and `package-lock.json`. Splunk Cloud only accepts an upgrade with
  a higher version. The gate then builds `dist/webprint-<version>.spl` and runs AppInspect; a
  failing gate stops the release. The package is committed as
  `releases/webprint-<version>-<commit>.spl` with its `.sha256`, where `<commit>` is the source
  commit it was built from. The engine version (`webprint/__init__.py`, written into every
  report) is separate and only changes when report output changes.

* **Build safety.** The build fails if a bundle contains dynamic code (`eval`, `new Function`,
  string timers, `blob:`/`data:` scripts, `importScripts`, streaming WebAssembly compiles, remote
  imports, absolute-URL fetches, workers other than the app's own `engine.worker.mjs`) or any
  non-ASCII byte. The WASM kernels are embedded as base64 in `engine.host.mjs` and compiled at
  run time. There are no CDN loads; every dependency is bundled.
* **Antivirus hygiene.** The bundles carry the CISA indicator table only wp-r18-v1 encoded
  (decoded in the browser). `tools/av_scan.mjs` runs inside the build and the package check and
  fails on CISA plaintext outside the `webprint_cisa_*` stanzas of `macros.conf`, on common
  antivirus triggers and on base64 binaries other than the pinned WASM kernel; with `clamscan`
  on PATH, `npm run avscan` also runs ClamAV (`--heuristic-alerts --detect-pua`). See
  APPINSPECT.md "AV / Defender hygiene".
* **Windows Defender check (release checklist).** On a Windows machine, extract the .spl
  (`tar -xzf webprint-<version>.spl -C <dir>`), then run
  `"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File <dir> -DisableRemediation`
  and `Get-MpThreatDetection` in PowerShell; expect no detection. On a false positive, submit
  the flagged file as a software developer through Microsoft's WDSI file submission (Microsoft
  Security Intelligence), with the app version and the .spl sha256, and record it in the release
  notes. A `windows-latest` CI runner (Defender is on) can run the same scan in a read-only job.
* **Notices.** `THIRD-PARTY-NOTICES.txt` is generated from the packages esbuild actually bundled;
  `ui/licenses/` holds licence texts for packages that ship none.
* **Reproducible packages.** Sorted entries, owner 0:0, files 644 and directories 755, mtimes from
  `SOURCE_DATE_EPOCH` (else the last git commit, else 0), fixed gzip header.
* **Generated tables.** `python -m webprint.jsexport` (engine tables and test vectors),
  `python -m webprint.promptexport` (the analyst prompt tables), `python -m webprint.ir macros`
  (`macros.conf`) and `node tools/ui_tables.mjs` (UI labels). Tests fail when one is stale.

## 11. The AppInspect gate

`sh ui/tools/appinspect.sh [dist/webprint-<version>.spl]` runs `splunk-appinspect inspect
--mode precert` with `--included-tags cloud` and with `--included-tags private_victoria`. It
passes when both have 0 error, 0 failure and 0 future_failure and every warning is justified in
[`APPINSPECT.md`](APPINSPECT.md). It uses `splunk-appinspect` from `PATH`, else
`WEBPRINT_APPINSPECT`, else it creates `splunk/.venv-appinspect` with version 4.4.1.

Latest result (splunk-appinspect 4.4.1, `webprint-0.1.1.spl`):

| Tag set | error | failure | future_failure | warning | success | not_applicable | skipped |
|---|---:|---:|---:|---:|---:|---:|---:|
| cloud | 0 | 0 | 0 | 1 | 96 | 150 | 1 |
| private_victoria | 0 | 0 | 0 | 1 | 94 | 148 | 1 |

The warning is `check_hostnames_and_ips` on `169.254.169.254` (the SSRF detection signature)
and on the CISA indicator addresses in `default/macros.conf`;
see APPINSPECT.md.

## 12. Tests

```sh
cd splunk/ui
npm test                    # every Node unit test (test/*.test.mjs): IR, ingest, engine, Python
                            # behaviours, vector store, compute, UI model, packaging, integration
npm run browser             # Playwright specs in Chromium (test/browser/*.spec.cjs)
cd ../..
pytest -q tests/test_splunk_app.py tests/test_js_parity.py tests/test_splunk_e2e.py
WEBPRINT_DOCKER_E2E=1 pytest -q tests/test_splunk_e2e.py -k docker      # the docker run below
```

* `tests/test_js_parity.py` runs the JS engine and the Python engine on the same IR and compares
  every stage (items, aggregates, fingerprints, vectors, report) on two estates in 11 variants.
* `tests/test_splunk_e2e.py` runs `npm test`, the browser specs (skip with
  `WEBPRINT_BROWSER_TESTS=0`), the prompt parity, and, with `WEBPRINT_DOCKER_E2E=1`, the docker
  run. Each part skips cleanly without node 22, `npm ci`, Playwright's Chromium or docker.
* The browser specs start Chromium with `--enable-unsafe-webgpu --enable-features=Vulkan
  --use-angle=swiftshader --use-webgpu-adapter=swiftshader`, so WebGPU runs on SwiftShader
  without a GPU. `rungs.spec.cjs` checks that the demo analysis gives the Python report's digest
  on every rung (and that the GPU really scored), `ladder.spec.cjs` the benchmark, device loss,
  no-adapter (VDI), CSP without `wasm-unsafe-eval` and storage fallbacks, `resume.spec.cjs`
  freeze/resume and reloads, `esm.spec.cjs` the JIT probe under `--jitless`, `ui.spec.cjs` and
  `demo.spec.cjs` every view and the demo, `search.spec.cjs` the header search (IP, CIDR, entity,
  invalid, not found), the investigate actions and a targeted demo run (banner on every tab,
  canonical report equal to Python's `report.target.py.json.gz`), with layout checks at 1280,
  1920 and 125% zoom in both themes; `classify.spec.cjs` the two-axis classification on Overview,
  Anomalies, Threat IPs, Campaigns, Investigate and Assets (light, dark and forced colours, 1280,
  1440, 1920 and 125% zoom, the matrix against the Python report and its Anomalies filter).

## 13. Docker end-to-end (a stand-in for Splunk Cloud)

```sh
splunk/docker/run_e2e.sh                 # reuse the wp-https container, or create it
RECREATE=1 KEEP=1 RUNGS=gpu,js splunk/docker/run_e2e.sh
```

It starts (or reuses) `splunk/splunk:latest` as `wp-https` with Splunk Web on HTTPS
(`admin` / `Webprint-test-1`, ports 8000 and 8089), loads the synthetic estate (seed 7) through
HEC in all three Event Hub shapes, builds, packages and installs the app, and then:

1. checks the SPL rows against the Python projection of the same files (`test_e2e.py`),
   including the CISA indicator slot `f29` row for row and the `~end` tag, and times the web and
   extras IR searches with and without the CISA macros (`_nocisa`);
2. runs the Python engine on the SPL rows (the reference report); feeds the 59 frozen CISA
   vectors to the SPL projection with `makeresults` (nothing indexed) and compares every row with
   the Python projection (`cisa_e2e.py`); analyses the CISA extra fixture (not indexed) with the
   Python and the browser engine, which must agree byte for byte (`cisa_fixture.py`);
3. streams the slices with the browser's ingest layer in Node (`ingest_e2e.mjs`);
4. logs in with Chromium (WebGPU on SwiftShader), opens the app, and for each rung
   (`gpu, wasm, js, single, main, auto`) drives the Data view (config, Plan, Build, Tune,
   Apply, Analyse) and compares the page's canonical report with the Python report byte for
   byte; checks that the GPU really scored on the GPU rung; checks "Copy LLM prompt" against
   `analyst.build_prompt` for every anomaly; screenshots every view into `app/`
   (deviceScaleFactor 2); boots the classic view. On every rung, between Apply and the full
   Analyse, it analyses `TARGET` (default `203.0.113.150`, `TARGET=none` skips it) from
   **Analyse one IP** over the live day and checks that the run opens in Investigate with FULL
   CHAIN, the banner on every tab, FULL CHAIN on Campaigns, fewer fetched rows than the full run
   (and as many as `ir fetch --target-ip` when `TARGET_IR` is set) and the canonical report
   against `REPORT_TARGET_PY` (default `report_target_py.json` next to `REPORT_PY`, written by
   `run_e2e.sh` step 5a with `ir fetch --target-ip` and `ir run --target-ip --live-window`). On
   the first rung it also types `SEARCH` (default `198.51.100.160`) into the header search box
   on the full run and checks that Investigate lists its sessions; the Data card, the targeted
   Investigate view and the search are screenshotted too (`page_e2e.cjs`); then the CISA checks:
   the Threat IPs tile and badge (203.0.113.150 strong), the Anomalies filter and the session
   panel's indicator ids, the Settings rule card, and the fixture's report opened through the
   Data view's file input (screenshots `cisa-threat-ips`, `cisa-session`, `cisa-rules`); then
   the classification checks: the Overview matrix, unknown share and AI tile equal the report, a
   matrix cell filters Anomalies to exactly that cell, Investigate shows the statement of the
   riskiest session, Campaigns and Threat IPs show the Execution column and Assets the per-host
   table (screenshots `classification-overview`, `-anomalies`, `-investigate`, `-assets`);
5. installs a stand-in for Enterprise Security (`docker/webprint_es_stub/`, test only: the
   notable, risk and threat_activity indexes, a KV ip_intel lookup with CIDR match and a
   notable macro chain), seeds it with notables, risk events and about 200 000 ip_intel rows
   (step 4e), runs the browser's context fetcher in Node against it as admin and as two
   restricted roles and checks every count against the seed, the guard, the SPL shapes, the
   pre-pass cost and Python = JS parity of the fed report (steps 5c and 5d, `ctx_e2e.mjs`,
   `ctx_e2e.py`); in the browser it turns Splunk context on and checks the tile, column,
   panel and settings card and that the page's report equals Python's (step 6b,
   `ctx_page_e2e.cjs`). `CTX=0` skips these steps, `CTX_BIG=0` skips the 1M-row pre-pass;
6. runs the AppInspect gate;

and writes [`docker/RESULTS.md`](docker/RESULTS.md). Last run: every rung **identical** to the
Python engine (1267 sessions, 462 anomalies, 13.7 MB canonical report).

## 14. Demo

`npm run demo` writes `docs/demo/` (served by GitHub Pages) with the bundles and the synthetic
estate's IR. The demo page has a strict CSP (`script-src 'self' 'wasm-unsafe-eval'`), runs the
real engine on the IR, and shows a badge when the report's SHA-256 equals the Python engine's
(`manifest.json`). **Analyse one IP** on the demo builds and tunes a scratch baseline from the demo
IR (so the run starts from the state Python's reference does, while the page's own config,
baseline and tune result are kept aside and put back after), analyses the live IR for the address, and
compares the targeted report with `report.target.py.json.gz` (`manifest.target_report`) for
`203.0.113.150`. With **Use baseline** off (the default on a fresh demo page, where no baseline is
loaded yet) it builds nothing and compares with `report.target_cold.py.json.gz`
(`manifest.target_report_cold`).
