# Webprint for Splunk

Webprint looks at the web traffic your Azure estate sends to Splunk through Event Hub and finds
the sessions that do not look like the rest. It reads:

* **Azure Front Door** access logs and **WAF** logs,
* **API Management** gateway logs,
* **App Service** HTTP logs,
* **Application Gateway** access logs and **WAF** (firewall) logs,
* and, if you have them, **Defender for Endpoint** process events, **Key Vault** audit events,
  **Entra ID** audit and sign-in logs, and **Microsoft Graph** activity logs.

For every client it builds sessions, describes each session as a fingerprint, and compares it with
a baseline of normal behaviour. It flags sessions that are unlike anything before (**OUTLIER**),
near-identical sessions from many clients (**CLUSTER**), sessions that match a known attack
pattern (**PATTERN**) and sessions that belong to a multi-day campaign (**CAMPAIGN**). Where the
extra sources join a campaign, it shows the kill chain from reconnaissance to cloud discovery,
including fast, adaptive automated attacks.

Each session also gets two separate assessments: **attack confidence** (is it malicious, and did
it get anywhere: attempted, indicated by status codes, or confirmed by host telemetry) and
**execution** (interactive, scripted automation, adaptive automation, or AI tooling recorded by
host telemetry; *unknown* with its reason when the logs cannot tell). Execution never changes a
score or verdict. User agents and payload wording are client claims and are never treated as
evidence of AI involvement.

All of this runs **in your browser**. Splunk runs only the searches that turn each Event Hub
record into a short row; the analysis, the vector store and the charts live in the browser tab,
in workers started from this app's own files. Nothing is sent anywhere else.

## Requirements

* Splunk Cloud, or Splunk Enterprise 10.4 or later, with Splunk Web on **HTTPS**. HTTPS makes
  the page a secure context, which unlocks WebGPU, the Origin Private File System and Web Locks.
  Over plain HTTP the app still works, more slowly, and says so in a banner.
* The **Splunk Add-on for Microsoft Cloud Services** collecting the diagnostic logs from Event Hub
  (sourcetype `mscs:azure:eventhub`).
* Microsoft Edge or Google Chrome 120 or later. A computer with a GPU is faster but not needed.

## Installing

Install `webprint-<version>.spl` from *Apps > Manage Apps > Install app from file*, or ask
Splunk Cloud support to install it. The app needs no setup page, no inputs, no indexes, no
saved searches, no KV store and no server-side code.

## Pointing it at your data

The searches use two macros. Change them in *Settings > Advanced search > Search macros* (app
`webprint`):

| Macro | Default | Change it to |
|---|---|---|
| `webprint_index` | `index=azure` | the index (or indexes) that hold your Event Hub data |
| `webprint_sourcetype` | `sourcetype="mscs:azure:eventhub"` | your sourcetype, if it differs |

The other macros (`webprint_ir_web`, `webprint_ir_extras`, `webprint_census`, ...) are generated
from the engine and should not be edited.

## Using it

1. Open **Webprint** and go to **Data**. Pick a baseline window (a week or more of normal
   traffic), press **Plan** to see what it holds, then **Build**. A window that fits the tab's
   memory is used whole. A larger one is sampled as whole time blocks spread over every weekday
   and half day, at least 2 % of its events (*Settings > Baseline sample minimum*); below that
   the build is refused before anything is fetched, with the choices. A sampled baseline shows
   **Sampled N %** wherever it is used, in the report and in export file names. The searches
   are sized from your Splunk search quota and retried when Splunk is busy (HTTP 408 or 429).
2. Pick a live window (by default the last hour) and press **Analyse**.
3. Read the results:
   * **Overview**: counts, the similarity histogram, a timeline, the riskiest entities and
     which sources are connected.
   * **Anomalies**: every flagged session with its verdict, risk, signals, matched patterns and
     the reasons for and against each, timing, motifs, its nearest baseline sessions, a link to
     its raw events in Search, and "Copy LLM prompt" for a second opinion from your own model.
   * **Patterns**: the pattern library with how often each matched, a map of all sessions
     coloured by archetype, emerging and vanished behaviour, drift, and shared request motifs.
   * **Campaigns**: a timeline of campaigns across days and networks with the kill-chain events
     from the extra sources, and the kill chain of each campaign stage by stage.
   * **Threat IPs**: one row per client address of the window: tiles for unique, likely
     malicious and new addresses, requests, the WAF-blocked share, malicious addresses blocked,
     the median time to detect (first seen to first malicious request) and to block (first
     malicious request to first WAF block) and requests that succeeded after a block, each with
     its change against the previous day or the first half of the day; per-hour or per-day
     series; a sortable top-IP table (a row opens Investigate with the address's Metrics card);
     attack types with MITRE ATT&CK ids, the outcome per attack type, the targeted assets and
     the Azure resources targeted (filter by subscription and resource group, with an Open in
     Azure portal link). It is computed only from the data of this run plus the baseline for
     "seen before": no history across runs, no threat intelligence, no response or ticket
     metrics, no outbound traffic.
   * **Assets**: for each Azure resource on the request path (Front Door, the WAF on each
     profile, API Management, App Service), which of the run's riskiest addresses and
     campaigns reached it and how far they got: Seen, Denied (WAF block, 401/403, failed
     attack) or Got through (a blocked route then a success, an attack answered 2xx/3xx, or a
     CISA indicator on that resource, shown as "IOC reached (CISA)" when it is the only reason). Each resource has a strip with its addresses, blocks,
     paths and risk and a link to the Azure portal; an exact "other" column sums the addresses
     without a column. The Table view is a keyboard grid of the same cells. A pinned cell opens
     Investigate on that address and the cell's hosts, its Threat IPs row or the Azure portal.
     Set `assets_enabled` to false in the configuration to leave it out.
   * **Workers**: ARTEX-style worker (intent) IDs, loot file names and self-naming tokens
     (`artex_<word>`, `artx_<hex8>`, `pentest-<word>`) found in URL paths and query values,
     Defender command lines, Entra audit names, Key Vault and AKS object names, each with a
     score and a confidence (*lead* or *strong lead*) and its reasons. They are client-written
     text: leads, never attribution, never a score, and their absence means nothing. A
     `pentest` token from an address in `cisa_authorized` or the IP allow-list is listed under
     authorised testing. Investigate takes `worker:` and `name:` queries. *KQL for these workers*
     downloads hunting queries for the workers the view lists. Sources: Renzon Cruz, "ARTEX
     workers leave their ID on your machines" (24 Dec 2026) and "ARTEX leaves its name in your
     logs" (25 Dec 2026); Wiz, "Inside Agentic Offensive Frameworks: Intent IDs" (25 Nov 2026);
     the code and queries are webprint's own. The research dataset AIR-DS-2026-001 by Renzon Cruz
     (Hugging Face r3nzsec/air-ds-2026-001-artex-mizan-chain, CC BY-NC 4.0) is an external
     evaluation source you obtain yourself; nothing from it is in this app.
   * **Graph**: clients, sessions, routes, hosts, campaigns and clusters as a network.
   * **CISA ARTEX indicators**: the app also matches every record against the indicators of
     CISA's Sigma rule 261455 for the ARTEX framework (TLP:CLEAR: addresses, domains, hashes,
     tool names, user agents, command lines). The search computes the matching indicator ids in
     Splunk; the browser receives only the ids. A "CISA IOC" badge (red strong, amber medium,
     grey weak; "@" when the listed address is the request's own, "shared" for a shared egress
     address) shows in Anomalies (filter "CISA IOC"), Investigate, Campaigns and Threat IPs
     (tile "CISA ARTEX indicator"), and the session panel lists each indicator with a link to the rule.
     Weak hits (the bare word "ARTEX", "zammad", a shared address) never make an anomaly on their
     own. Settings > Detection rules shows the rule's provenance, what these logs cannot show,
     the run's status, and turns matching off for the next analysis; set `cisa_suppress` to
     silence a benign id and `cisa_authorized` to mark an approved test in the configuration.
   * **Traffic features** (Threat IPs columns UA, Params (HPP), Header set; an Overview card):
     user-agent rotation, site-wide rises in distinct user agents, repeated parameter names and
     header-name sets where the logs carry them. Descriptive only: they change no score.
   * **KQL export**: Threat IPs > Export > *KQL hunting queries (.kql)* writes read-only hunting
     queries for Microsoft Sentinel / Log Analytics (High-fidelity addresses, threat addresses,
     worker IDs and names). Only validated addresses, IDs and tokens enter a query; the file is
     a download and nothing is sent anywhere.
4. **Look up one address.** Type an IP address, a range in CIDR notation, or an entity id (the
   `ip:` or `net:` ids the tables show) in the search box at the top (press `/` to jump to it, Enter to
   search, Escape to clear). The **Investigate** tab then shows everything the open run knows
   about it: a summary (network, first and last seen, sessions, anomalies, worst verdict,
   patterns, campaigns and signals), every session of the address and of its /24 (/64 for IPv6),
   anomalous or not, the kill chain of its campaigns, similar sessions, and buttons to show it in
   the graph and to open its raw events in Search. Search computes nothing new.
5. **Analyse one IP.** To look at one address or range over a window you have not analysed, use
   **Data > Analyse one IP**: enter up to 16 addresses or ranges (IPv4 /16 or narrower, IPv6 /48
   or narrower), a From/To window, and press **Analyse** (**Estimate** first counts the rows).
   Only that traffic is fetched from Splunk (the sign-in, Defender, Key Vault and audit sources
   come in full), so a long window stays cheap. The run opens in Investigate, and a banner on
   every tab says it is a targeted run: clusters, emerging and vanished behaviour and drift need
   every client and are not evaluated, and campaigns, shared motifs and the rarity of a route or
   client are computed from the target and the baseline only. The address's own sessions are
   judged against the baseline as in a full run. A targeted run never learns and never changes
   the baseline.
6. **Settings** shows what your browser can do and which compute path was chosen, and holds the
   engine configuration (the same JSON the Python `webprint --config` reads).

The baseline and the runs live in the browser tab's memory. If the browser puts the tab to
sleep, the work pauses and carries on when you come back. If the tab is reloaded or discarded,
build the baseline again (the same window gives the same baseline).

## What each source adds

| Source | Adds |
|---|---|
| Front Door access | every request through Front Door: the backbone of sessions |
| Front Door WAF | WAF verdicts and rule names, joined to the requests |
| API Management | API operations, subscriptions and key errors |
| App Service HTTP | requests that reached App Service, including ones that bypassed Front Door |
| Application Gateway access | every request through the gateway, joined to its WAF rows by transaction id; whole-second timestamps, so timing signals that need sub-second order are shown as missing |
| Application Gateway WAF | WAF matches; in Detection mode they were not blocked, and webprint never counts them as blocks |
| Defender process events | web-server child processes (web shells): the foothold stage |
| Key Vault audit | secret reads: the credential-access stage |
| Entra audit | credential and role changes: the privilege stage |
| Entra sign-ins | password spraying against Entra ID |
| Graph activity | directory enumeration: the cloud-recon stage |
| AKS audit, DNS query logs | ARTEX worker IDs and names only (no kill-chain stage); off by default in Settings because the search scans their volume |

## Speed, and Microsoft Edge settings

At start-up webprint checks what the browser offers and runs a short benchmark to choose the
fastest of: WebGPU, WebAssembly SIMD workers, JavaScript workers, a single worker, or the page
itself. Every path gives exactly the same results; only the speed differs.

* **Enhanced security mode.** If Edge runs Splunk without its JavaScript compiler, webprint shows
  a banner. Ask your administrator to add your Splunk site to the `JavaScriptJitAllowedForSites`
  policy, or turn enhanced security off for the site from the padlock icon.
* **Sleeping tabs.** Edge may put a background tab to sleep during a long build. The work pauses
  and continues when the tab is shown again; a tab Edge discards loses its in-memory baseline.
  Administrators can exempt the Splunk site with the sleeping-tabs
  block-list policy (`SleepingTabsBlockedForUrls`; check the name in the Edge policy reference).
* **Splunk permissions.** Analysts need the `search` capability, read access to the index named
  in `webprint_index`, and a search time window long enough for the baseline. The app reads the
  user's own search quota (disk and concurrent searches) from Splunk and stays inside it; with
  Splunk's default user quota (100 MB, 3 searches) a build runs two searches at a time.
* **Virtual desktops without a GPU.** WebGPU is skipped; the CPU paths are used.

## Privacy

* The browser receives only the fields the engine reads: client IP, host, route, status, user
  agent, timings, WAF and API Management fields and the like. Request bodies, the Cookie header
  and the values of request headers other than User-Agent, X-Forwarded-For, X-Azure-Ref and
  Referer are not sent (API Management header names are, with a present/absent mark, and App
  Service sends only whether a cookie was present). Some fields that are sent can hold sensitive values as Azure logged them: the full
  request URI with its query string, the full Referer, and the WAF match values (Application
  Gateway `DetailedData` included), which can
  contain a cookie value, a POST parameter such as a password, or a header such as
  Authorization. These reach the browser's memory and are redacted there as each row is
  parsed; only redacted values are stored or exported. The rows are fetched through search
  jobs, so they also sit in each job's results on the search head until the app deletes the job
  when the slice is read (or the job expires, after 10 minutes without use). Give the app only
  to users who may read the underlying index.
* Baselines and results stay in the tab's memory. The benchmark decision and scratch data are
  kept in this browser profile's storage (OPFS or IndexedDB), in a folder per Splunk user. Browser storage is shared by everyone who uses the same browser
  profile on the same Splunk site, so it is not an access-control boundary. Use
  *Settings > Clear my data*, or an InPrivate window on shared machines.
* The app makes no network calls except to this Splunk site. It has no telemetry and calls no
  AI service; "Copy LLM prompt" only copies text.

## Troubleshooting

* *"webprint could not start"*: check that the app is enabled and that the browser is Edge or
  Chrome 120 or later.
* *No rows*: check the two macros, and that the add-on's sourcetype matches.
* *An empty slot in Data > IR diagnostics*: your Event Hub data spells a field differently;
  report it with a sample record.
* *HTTP 401 or 403 during a build*: the Splunk session expired; log in again and reload.
* *"Your Splunk search disk quota (N MB) is used by other searches"*: other searches of the same
  user hold the quota; let them finish or delete them in *Activity > Jobs*, or ask an admin to
  raise the role's disk quota.
* *"This window needs a sample below the minimum"*: build the newest days it offers, lower the
  minimum, or raise the memory budget in Settings on a machine with more memory.
* *Slow analysis*: see Settings > Capabilities. Enhanced security mode and missing HTTPS are the
  usual causes.

## Licences and trademarks

See `LICENSE`. Third-party licences are listed in `THIRD-PARTY-NOTICES.txt`, which also credits
CISA for the ARTEX indicator data (Sigma rule 261455, TLP:CLEAR; derived data, not endorsed by
CISA). Microsoft, Azure,
Entra, Edge and Defender are trademarks of the Microsoft group of companies; Splunk is a
trademark of Splunk LLC. This app is not affiliated with either.
