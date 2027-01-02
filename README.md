# App_azureweb: webprint

**[Live demo](https://adamliq.github.io/App_azureweb/)**: the full app running in your browser on a synthetic Azure estate (16 planted attacks, including a simulated ARTEX-like adaptive attack). Nothing to install and no server: the engine runs in the page and shows it matches the Python engine.

Webprint flags web sessions that may come from attackers: scanners, credential stuffing, leaked
API keys, web shells, floods and fast, adaptive automated attacks (ARTEX-like). It reports AI
involvement only when host telemetry records an AI tool. Otherwise it says "AI involvement
unconfirmed", or at most "AI assistance suspected" (capped at medium) when the behaviour points
that way. It works from the
**Azure web logs** that diagnostic settings stream to **Azure Event Hubs**: Front Door access
logs, Front Door WAF logs, API Management gateway logs, App Service HTTP logs and, since 0.1.7,
Application Gateway access and firewall logs. It can also read five optional cloud sources
(Defender process events, Key Vault, Entra audit and sign-in logs, Microsoft Graph activity) to
follow an attack past the web tier, and two marks-only sources (AKS audit, DNS query logs) for
ARTEX worker IDs and self-naming tokens.

It is the third member of a family that applies Splunk's PLoB (*Post-Logon Behaviour
Fingerprinting and Detection*) to a new kind of log:

* [fortiprint](https://github.com/adamliq/App_fingerprinter) works on FortiGate traffic;
* [entraprint](https://github.com/adamliq/App_azurefingerprinter) works on Entra ID sign-ins;
* webprint works on HTTP requests.

Webprint keeps their pipeline and swaps in web semantics. It cuts the requests of each client IP,
API key, user, /24 network and origin site into activity sessions, and builds a fingerprint of
each session, with the key signals first. It then embeds the fingerprints and hunts for two
things:

* **Outliers:** sessions unlike anything in the baseline, such as a scanner, a web shell being
  polled, or a partner's API key used from seven hosting networks.
* **Clusters:** near-identical sessions across several networks, such as a credential-stuffing
  kit or an L7 flood.

On top of that, it does **pattern identification**:

* it scores each session against a library of 29 known patterns (`vuln_scanner`,
  `credential_stuffing`, `bola_enumeration`, `web_shell_c2`, `agentic_attack`...);
* it finds new kinds of behaviour (*emerging* archetypes) and behaviour that stopped
  (*vanished* archetypes);
* it links sessions into **campaigns** across days and networks;
* for fast automated attacks, it builds a **kill chain**: the web stages are joined to the shell the
  web server spawned, the Key Vault reads, the privilege change and the Graph reconnaissance
  that followed.

The signals follow the behaviour of adaptive automation:

* rapid, varied requests (hundreds of routes in minutes, sub-second think time);
* retries mutated after each WAF block;
* bursts of failed sign-ins;
* tool and agent-framework user agents (`ARTEX`, `python-httpx`, `curl`, headless Chromium, Nmap):
  client claims, used as attack indicators only;
* a web server process spawning shells;
* fast Key Vault reads after a privilege change;
* high client error rates combined with path exploration.

### Classification: two axes

Every session gets two separate assessments ([DESIGN.md 13.14](DESIGN.md)):

* **Attack confidence** (is it malicious?): high, medium, low or none, with its basis (the
  triage verdict, or the session's attack signals) and an outcome: *attempted*, *indicated
  (status-inferred)* or *confirmed (host telemetry)*. A WAF match, 403, 500 or 2xx is an
  indication, not proof of exploitation.
* **Execution** (how was it run?): *interactive*, *scripted automation*, *adaptive automation*,
  *AI assistance suspected*, *AI tooling recorded*, *mixed* or *unknown*, each with a confidence,
  the evidence for and against, and the inputs that were missing. The evidence is measured from
  the logs: request rates and bursts, timing variation, requests in flight, new routes per minute,
  how the client reacted to failures, limits and blocks.

The two never change each other, and in this release execution changes no score, verdict or
campaign. User agents, AI-like wording and prompt text are client claims: listed, never
attribution evidence. "AI tooling recorded" needs host telemetry (Defender) joined to the
campaign; otherwise the statement says "AI involvement unconfirmed". Sessions that cannot be
assessed (too few requests, no status, incomplete telemetry, conflicting indicators) are shown as
*unknown* with the reason, and each session carries a telemetry completeness score that caps its
confidence. The Overview shows the attack-by-execution matrix (a cell filters Anomalies), the
unknown share among medium and high attacks and the completeness of each log field.

**Reaction to failures** (DESIGN.md 30) is a measured pattern of how a client reacts when
something fails. It has three sub-signals:

* **Pause after failures**: after WAF blocks and 403s (else 404s and other 4xx), most pauses fall
  in 1–10 s with moderate variation, while the same client reacts in under a second after
  successes. Scripts react in under a second either way. People pause longer and less
  regularly. The 1–10 s band is the "model is thinking" loop of an AI agent.
* **Rephrased after a WAF block**: the next attack on the route has a new shape, not just a
  re-encoding, a re-ordering or a payload already tried on another route.
* **Followed an error**: after a request-shape error (400, 405, 411, 412, 415, 422 or an APIM
  validation error), the next request on the route keeps its parameters and adds 1–3 new names.
  The logs carry no response body, so "tried the parameter the 400 named" is approximated this
  way.

The family fires on two of the three with no contra: backoff, a fixed sleep, script or human
pauses, payload replay, parameter mining, or an interactive or mixed primary. It is observed
behaviour, never proof. On a session already labelled adaptive automation (medium or above),
the family on its own gives *AI assistance suspected* at **low**, shown as "AI assistance
suspected (low, behaviour only)": behaviour alone supports only low confidence. Medium needs an
external corroborator (an attributed CISA address, campaign tooling, an analyst label or a
known JA4): with one, the family raises the label from low to medium. It never goes above
medium, never counts as a corroborator, and never changes a score, verdict, attack tier,
campaign or High-fidelity result. `--ai-reaction-mode strict` keeps the stricter rule (no label
without a corroborator). It needs millisecond timestamps (1-second data gives "missing: coarse
timestamps"), `timeTaken` for the pause after the failing request ends, and the WAF log for the
rephrase. Query values are reduced to a non-reversible character-class shape at parse time,
before redaction; the shape is never stored in the report and never sent to the LLM analyst.
Each address has an **AI fidelity** reason list: which signals fired with their values, which
did not or were contradicted, which data was missing, the ceiling (medium from web logs; AI
tooling recorded only with host telemetry) and what would raise it. In the demo,
`203.0.113.150` and `198.51.100.160` (the simulated ARTEX-like planner) read "AI assistance
suspected (low, behaviour only)"; the look-alikes (a Burp Repeater user, a human pentester, a
flood bot with a jittered ~1 s sleep, a replaying fuzzer) do not.

**New in 0.1.7** ([DESIGN.md 31](DESIGN.md)):

* **Application Gateway** access and firewall logs (`AGWAccessLogs` / `ApplicationGatewayAccessLog`,
  `AGWFirewallLogs` / `ApplicationGatewayFirewallLog`), joined on the transaction id. A WAF in
  Detection mode records matches that were **not** blocked; webprint never counts them as blocks
  (section J).
* **Traffic features**, descriptive only: user-agent rotation per address and site-wide rises in
  distinct user agents, repeated parameter names, header-name sets and expected browser headers
  where the logs carry them (section L).
* **Payload structure**: entropy and variety of query values, measured before redaction as
  numbers only. Varied, structured payloads right after error responses (S) can stand in for
  "rephrased after a WAF block" in the reaction pattern, with the same caps: behaviour alone
  gives at most *AI assistance suspected (low, behaviour only)* (section L).
* **ARTEX worker IDs and self-naming tokens** as leads in a new **Workers** view: never
  attribution, never a score, and absence is never "not ARTEX" (section K).
* **KQL hunting queries** for Microsoft Sentinel / Log Analytics from a run: download in the app
  or `webprint kql` (section M).

Each finding then gets a context-aware triage, heuristic by default. Secrets and personal data
(cookies, bodies, subscription keys, query values, password-like WAF match values) are removed
at parse time and never stored. See **[DESIGN.md](DESIGN.md)** for the full design, and
**[docs/CATALOGUE.md](docs/CATALOGUE.md)** for how each detection in the catalogue is covered.

Webprint is built for large estates. Parsing and aggregation run as a parallel
map/shuffle/reduce over byte ranges of the input, with bounded memory and spills to disk.
Results are deterministic and do not depend on `--workers`.

## Contents

* [Live demo](https://adamliq.github.io/App_azureweb/)
* [Screenshots](#screenshots)
* [Overview](#overview)
* [How to use](#how-to-use): [in Splunk Cloud](#a-in-splunk-cloud-the-browser-app),
  [from the command line](#b-from-the-command-line), [live from Event Hub](#c-live-from-event-hub),
  [investigate one IP](#d-investigate-one-ip), [Threat IPs](#e-threat-ips),
  [Asset engagement](#f-asset-engagement), [CISA ARTEX indicators](#g-cisa-artex-indicators),
  [Splunk context](#h-splunk-context-enterprise-security), [IP allow-list](#i-ip-allow-list),
  [Application Gateway](#j-application-gateway), [ARTEX marks and Workers](#k-artex-worker-ids-self-naming-and-the-workers-view),
  [Traffic features and payload structure](#l-traffic-features-and-payload-structure),
  [KQL hunting queries](#m-kql-hunting-queries), [Baseline at scale](#n-baseline-at-scale-quotas-and-sampling),
  [Baseline in slices: resume and the slice cache](#o-baseline-in-slices-resume-and-the-slice-cache)
* [Command-line quick start](#quick-start), [Connecting to Event Hub](#connecting-to-event-hub),
  [Splunk Cloud app](#splunk-cloud-app), [Command line](#command-line),
  [Evaluation on AIR-DS-2026-001](#evaluation-on-air-ds-2026-001), [Sources](#sources),
  [Tests](#tests), [Known gaps](#known-gaps)

## Screenshots

The Splunk Cloud app running in Splunk Web (HTTPS, Chromium with WebGPU). It analyses one live
day of the synthetic estate (`webprint synth`, seed 7) against a 10-day baseline that it built
from Splunk itself. Every view below comes from that one run; its report matches the Python
engine's byte for byte. Click an image for full size. To try it yourself, open the [live demo](https://adamliq.github.io/App_azureweb/).

| | |
|---|---|
| **Overview**: sessions, anomalies, likely malicious, clusters, campaigns, emerging behaviour; similarity to the baseline with the OUTLIER and CLUSTER thresholds; sessions over time by verdict; top entities by risk | **Anomalies**: every flagged session, sorted by risk, and the session panel with its verdict, the reasons, ATT&CK techniques, catalogue ids and recommended actions (here the simulated ARTEX-like adaptive attack from `198.51.100.160`) |
| [![Overview](screenshots/01-overview.png)](screenshots/01-overview.png) | [![Anomalies](screenshots/02-anomalies.png)](screenshots/02-anomalies.png) |
| **Campaign kill chain**: the adaptive automated attack from `203.0.113.150` (AI assistance suspected at low from the reaction signals alone: behaviour only, no external corroborator), all 8 stages in 75 minutes: failed Entra sign-ins, `w3wp.exe → cmd.exe`, Key Vault reads, a new service-principal credential, Graph reconnaissance | **Pattern library**: the 29 known patterns with how many sessions, entities and anomalies each matched, with ATT&CK and catalogue ids |
| [![Kill chain](screenshots/07-campaigns-kill-chain.png)](screenshots/07-campaigns-kill-chain.png) | [![Patterns](screenshots/03-patterns.png)](screenshots/03-patterns.png) |
| **Archetype map**: every session vector projected to 2-D (WebGL2 in a worker), coloured by archetype; anomalies outlined, emerging groups haloed | **Emerging, vanished, drift**: behaviour that is new today, behaviour that stopped, and how the mix shifted |
| [![Archetype map](screenshots/04-patterns-archetype-map.png)](screenshots/04-patterns-archetype-map.png) | [![Emerging](screenshots/05-patterns-emerging.png)](screenshots/05-patterns-emerging.png) |
| **Campaigns**: sessions linked across days and networks, with the extra-source events on the same timeline | **Graph**: clients, sessions, hosts, campaigns and clusters (ForceAtlas2 layout in a worker) |
| [![Campaigns](screenshots/06-campaigns.png)](screenshots/06-campaigns.png) | [![Graph](screenshots/08-graph.png)](screenshots/08-graph.png) |
| **Data**: build the baseline from Splunk, tune, analyse a live window, import or export state | **Settings**: what the browser offers, the compute path in use and its benchmark (every path gives identical results), storage, configuration |
| [![Data](screenshots/09-data.png)](screenshots/09-data.png) | [![Settings](screenshots/10-settings-capabilities.png)](screenshots/10-settings-capabilities.png) |
| **Investigate one IP**: a targeted run of `203.0.113.150` over the live day (3 253 of 56 185 rows fetched, 1.6 s against 16.7 s for the whole day): the banner, the address's summary with its campaign's FULL CHAIN, and its Threat IPs metrics | **Analyse one IP**: the Data card for a targeted run: an address or range, a window, learn always off, *Use baseline* on (the loaded baseline) |
| [![Investigate one IP](screenshots/11-investigate-ip.png)](screenshots/11-investigate-ip.png) | [![Analyse one IP](screenshots/12-data-analyse-one-ip.png)](screenshots/12-data-analyse-one-ip.png) |
| **Search**: `198.51.100.160` typed in the header search box on the full run: every session of the address and of its /24, with verdicts and a link to the raw events in Search | **Threat IPs**: one row per client address of the run: tiles with changes against the first half of the day, per-hour series, the top-IP table (a row opens Investigate with the address's metrics), attack types with MITRE ATT&CK ids, outcome per attack type, targeted assets and Azure resources |
| [![Search](screenshots/13-search.png)](screenshots/13-search.png) | [![Threat IPs](screenshots/14-threat-ips.png)](screenshots/14-threat-ips.png) |
| **IP metrics**: the Threat IPs row of `203.0.113.150` opens Investigate with its Metrics card: first and last seen, new against the baseline, status and WAF mix, attacks with ATT&CK ids, kill-chain stages, FULL CHAIN, assets, the Azure resources with *Open in Azure portal* links, time to detect and to block | **CISA indicators in Threat IPs**: the CISA tile filters the table to addresses whose sessions matched the CISA ARTEX indicator table (here `203.0.113.150`, strong: a string and a user-agent indicator); the totals line names the table tag `c261455@fceb8a6c854a` |
| [![IP metrics](screenshots/15-ip-metrics.png)](screenshots/15-ip-metrics.png) | [![CISA Threat IPs](screenshots/16-cisa-threat-ips.png)](screenshots/16-cisa-threat-ips.png) |
| **CISA indicators in a session**: the Anomalies CISA filter and the session panel's CISA block: strength, requests per category, the indicator ids with links to the CISA rule; only ids are stored, never the matched log text | **CISA rule card**: Settings shows the vendored rule file (sha256, TLP:CLEAR, dates, source), the compiled table digest, the indicator counts by kind, the on/off switch and where each kind can be seen per log source |
| [![CISA session](screenshots/17-cisa-session.png)](screenshots/17-cisa-session.png) | [![CISA rules](screenshots/18-cisa-rules.png)](screenshots/18-cisa-rules.png) |
| **Asset engagement** (dark): the Azure resources on the request path (Front Door, its WAF, APIM, App Service) against the riskiest addresses and campaigns of the run, every column by default (anomalous or not; the *Anomalous or CISA IPs only* toggle starts unchecked). Each cell shows how far an address got on that resource: *Seen*, *Denied* or *Got through* (hatched red). The strip gives each resource's addresses, blocks and risk; per-hour sparklines are on the right | **Asset engagement** (light): the same run in the light theme. The exact *other* column sums every address that has no column of its own |
| [![Asset engagement](screenshots/19-asset-engagement.png)](screenshots/19-asset-engagement.png) | [![Asset engagement, light](screenshots/20-asset-engagement-light.png)](screenshots/20-asset-engagement-light.png) |
| **Asset detail**: the Table view (the accessible primary view, one labelled cell per address and resource) with the cell `203.0.113.150 × contoso-fd` pinned: why it got through, status mix, WAF rules, ATT&CK, the CISA indicator, hosts, and *Investigate on these hosts*, *Threat IPs row* and *Open in Azure portal* | **Splunk context in Threat IPs** (dark): the *ES context (not scored)* column (notables, open ones, ES risk), the **TI** tag on verdicts fed by ES threat intel, the gap list (likely malicious, no ES notable in the look-back; TI-only rows hidden) and "ES closed it, webprint disagrees" |
| [![Asset detail](screenshots/21-asset-detail.png)](screenshots/21-asset-detail.png) | [![Splunk context in Threat IPs](screenshots/22-context-threat-ips.png)](screenshots/22-context-threat-ips.png) |
| **Splunk context, light**: the top of the tab in the light theme: the Splunk context tile (in ES notables and open; likely malicious, no ES notable; ES closed, webprint disagrees) and the status chip (sources, fed entries, *Download context input*) | **ES context of one address**: the Investigate panel of `203.0.113.150` with its notables (rule, side, status class, Incident Review link), the ES risk events and the threat-intel entry that fed WEB-031, marked scored; notables and risk are marked context only |
| [![Splunk context, light](screenshots/23-context-threat-ips-light.png)](screenshots/23-context-threat-ips-light.png) | [![ES context panel](screenshots/24-context-ip-panel.png)](screenshots/24-context-ip-panel.png) |
| **Splunk context settings**: what the role can read (ES app, notable macro and its plan, ip_intel and its match type, the indexes), the guard, the look-back and the limits | **No access is not zero**: the same card for a role that cannot read ES: every source *not available* with its reason; the Threat IPs cells show "–", never 0 |
| [![Splunk context settings](screenshots/25-context-settings.png)](screenshots/25-context-settings.png) | [![Splunk context unavailable](screenshots/26-context-unavailable.png)](screenshots/26-context-unavailable.png) |
| **ES context marks in Assets**: with Splunk context, the address columns carry ● (open ES notable), ○ (notables, none open or open status unknown) and **TI** (threat intel, scored when it fed WEB-031) in the accent colour, and a campaign label counts its members with an open notable (`· 3●`). Display only: cells keep their outcome colour; an "ES context marks" toggle (off by default when more than 30 % of the address columns would be marked); the Table view and the pinned detail say the same in words | |
| [![ES context marks in Assets](screenshots/27-context-asset-marks.png)](screenshots/27-context-asset-marks.png) | |
| **Classification** (Overview): attack confidence by execution for every session of the run; a cell opens Anomalies filtered to it. Unknown execution among medium and high attacks is shown, never hidden; AI tooling is counted only from host telemetry (none here); telemetry completeness and the least complete log fields; sessions over time stacked by execution | **Classification in Anomalies**: the Attack column (tier, basis mark *A* for the triage verdict, outcome), Execution and AI, with tier and execution filters; the session panel opens with the statement, the Attack and Execution boxes and the client claims (here `198.51.100.160`: AI assistance suspected, low, behaviour only; the Execution cell reads "AI suspected · low, behaviour only") |
| [![Classification](screenshots/28-classification-overview.png)](screenshots/28-classification-overview.png) | [![Classification in Anomalies](screenshots/29-classification-anomalies.png)](screenshots/29-classification-anomalies.png) |
| **Classification in Investigate**: `203.0.113.150`'s sessions with Attack and Execution columns, the execution mix, the highest tier and the statement of its riskiest session ("High-confidence automated attack with adaptive behaviour; AI assistance suspected (low: failure-conditioned reaction pattern: ...; behaviour only, observed, not proof).") and its AI-fidelity card | **Classification by host** (Assets): per edge host, sessions by attack tier and execution, the unknown share, mean telemetry completeness and AI tooling recorded from host evidence only |
| [![Classification in Investigate](screenshots/30-classification-investigate.png)](screenshots/30-classification-investigate.png) | [![Classification by host](screenshots/31-classification-assets.png)](screenshots/31-classification-assets.png) |
| **Analyse one IP without a baseline**: *Use baseline* unticked on the Data card of the docker run (it is checked when a baseline is loaded, and forced off and explained when none is): the address is analysed from the window alone, with the current settings; only a strong attack match (an attack pattern or a threat indicator) flags a session, so 0 flagged is possible | **Job panel, mid-run**: the full Analyse of the live day from Splunk: the stage and "Step n of m", the counts so far, and Details with every engine stage (the preflight's *Estimating the window* done), the compute rung and the memory estimate |
| [![Use baseline off](screenshots/32-data-use-baseline.png)](screenshots/32-data-use-baseline.png) | [![Job panel](screenshots/33-job-panel.png)](screenshots/33-job-panel.png) |
| **Memory preflight**: Analyse with the tab's memory budget set below what the live day needs: refused before anything is fetched, with the choices: shorten the window, analyse one IP, split into consecutive runs, sample whole time blocks, the CLI command for a bigger machine, or run anyway (typed confirmation) | **Time lapse in Investigate**: the card of `203.0.113.150` on the full run: 801 requests in 1 session in 1-minute buckets (UTC), requests by status with the WAF-blocked line, WAF actions, the session in its attack-tier lane, the address and campaign events and the Azure resource lanes ("3 of 3"); Play, Step and the scrubber move the cursor |
| [![Memory preflight](screenshots/34-memory-preflight.png)](screenshots/34-memory-preflight.png) | [![Time lapse in Investigate](screenshots/35-ip-timelapse.png)](screenshots/35-ip-timelapse.png) |
| **Time lapse table**: the same card in its Table view: one row per bucket (requests, blocked, status classes, WAF actions, sessions active), the cursor's bucket marked, "70 of 70 buckets have activity", *Columns* for the rest and *Download CSV* | **Time lapse drawer in Threat IPs**: the row's *Time lapse* button opens a modal drawer over the tab (`#ips?tl=203.0.113.150`; only an exact, valid address is taken); the cursor stepped to 09:03, its bucket read out above the chart; Esc closes it and returns focus to the button |
| [![Time lapse table](screenshots/36-ip-timelapse-table.png)](screenshots/36-ip-timelapse-table.png) | [![Time lapse drawer](screenshots/37-threat-ips-timelapse.png)](screenshots/37-threat-ips-timelapse.png) |
| **Graph filters**: the *Likely malicious* preset with *Dim*: the other nodes stay in place, greyed; the status line says "Highlighting 293 of 1,027 nodes and 559 of 1,956 links · 114 of 470 drawn sessions match"; *Filters (1 active)* opens the panel of every filter with its counts | **Graph Table view**: the same filter as a table of the shown nodes (kind, label, type, verdict, risk, start, links), "Showing 293 of 1,027 nodes"; Nodes or Links, every drawn node on request, and CSV. It is always available, and the default under forced colours or without WebGL2 |
| [![Graph filters](screenshots/38-graph-filters.png)](screenshots/38-graph-filters.png) | [![Graph table](screenshots/39-graph-table.png)](screenshots/39-graph-table.png) |
| **IP allow-list in Settings** (the demo run, section I): four entries with their reason, expiry, status and hits in the open run (`203.0.113.150`: 1 conflict); *Import...*, *Paste...*, *Export* as CSV, text or JSON, *Add* with a required reason, and the conflicts of the open run | **Import preview**: `whitelist.csv` before anything is applied: 4 entries ready, the Added/Changed/Unchanged counts, what the file covers, a *broad* warning on the IPv6 /48 (Apply stays disabled until *I checked them* is ticked), **Merge** or **Replace**, "Applies to 1 open run" |
| [![IP allow-list in Settings](screenshots/40-allowlist-settings.png)](screenshots/40-allowlist-settings.png) | [![Allow-list import preview](screenshots/41-allowlist-import.png)](screenshots/41-allowlist-import.png) |
| **Allow-listed in Threat IPs**: *Show allow-listed (2)* on: `198.51.100.23` stays in the table, greyed at the end, its verdict kept and marked *Allow-listed* (action *Remove...*); the note counts what is hidden by default and the conflict banner names `203.0.113.150` | **CISA conflict banner** (Overview): the ARTEX address is allow-listed but hits a CISA indicator and a full kill chain, so it is never hidden: the red banner names it (a link to Investigate) and the Likely malicious tile says "2 allow-listed hidden" |
| [![Allow-listed in Threat IPs](screenshots/42-allowlist-threat-ips.png)](screenshots/42-allowlist-threat-ips.png) | [![Allow-list conflict banner](screenshots/43-allowlist-conflict.png)](screenshots/43-allowlist-conflict.png) |
| **High fidelity in Threat IPs** (section E): the preset keeps the addresses with two or more independent evidence families: "1 of 623 listed addresses ... (33 have one)"; `203.0.113.150` with *telemetry* and *web* in the Why column, the reasons open (its CISA hits are client-written, not counted as a listing), the exports CSV, IP list and Splunk lookup, and the AI fidelity column ("suspected · low, behaviour only") | **AI fidelity in Investigate**: the reason list of `198.51.100.160`: "AI assistance suspected (low, behaviour only)"; pause, rephrase and follow fired with their values (median pause 2–4 s after 67 WAF blocks or 403s); missing: host telemetry and an external corroborator; ceiling medium from web logs; next: medium needs one external corroborator; High fidelity: does not qualify (web only) |
| [![High fidelity in Threat IPs](screenshots/44-threat-ips-high-fidelity.png)](screenshots/44-threat-ips-high-fidelity.png) | [![AI fidelity in Investigate](screenshots/45-investigate-ai-fidelity.png)](screenshots/45-investigate-ai-fidelity.png) |
| **Reaction to failures in a session**: the ARTEX session of `203.0.113.150` in Anomalies: three evidence lines with their state words (paused after 74 WAF blocks or 403s and under a second after successes, rephrased 16 of 35 blocked attempts on 5 routes, added a new parameter after 6 of 6 request-shape errors), "AI assistance suspected at low from this pattern alone (behaviour only)" and "observed client behaviour; not proof of AI involvement" | **High fidelity, dark**: the same preset in the dark theme; family chips carry a word and a border, never colour alone |
| [![Reaction to failures in a session](screenshots/46-anomalies-reaction.png)](screenshots/46-anomalies-reaction.png) | [![High fidelity, dark](screenshots/47-threat-ips-high-fidelity-dark.png)](screenshots/47-threat-ips-high-fidelity-dark.png) |
| **Workers** (0.1.7, the second demo: *Run the AGW + ARTEX demo* on the Data tab; synthetic Application Gateway estate, contoso names): three worker IDs of `203.0.113.77`, each a *strong lead* with its reasons (seen on more than one host or source, concurrent IDs, full task path, ARTEX keyword nearby), hosts, sources (Application Gateway access, Defender process events), first and last seen; the detail of `i314` ("lifetime not judged (short run)"), the host-layout line "heuristic; not counted as AI tooling", "Lead, not attribution; absence is not evidence" and the CISA-versus-marks note | **Source coverage** on the same run: Application Gateway access and firewall with their table names, 3 layer-4 and 1 internal rows dropped, the join rate by transaction id, "WAF mode: 1,417 rows in Detection mode. Detection: matches were not blocked.", the whole-seconds note, AKS audit and DNS as marks-only sources, Front Door and APIM "not in this run", and "SMB share names not readable: gap" |
| [![Workers view](screenshots/48-workers.png)](screenshots/48-workers.png) | [![Source coverage with Application Gateway](screenshots/49-overview-agw-coverage.png)](screenshots/49-overview-agw-coverage.png) |
| **Threat IPs traffic columns**: UA (distinct user agents; `198.51.100.230` "8+ · rotating in a session"), Params (HPP) ("12 (12 conflicting)": repeated parameter names, never called an attack), Header set ("not logged": Application Gateway logs no request headers) and ARTEX ("3 workers, 4 names · strong"); the *UA rotation* and *ARTEX marks* filters | **Export menu with KQL**: what (Everything, High-fidelity IPs, Threat IPs, Worker IDs, Self-naming tokens), tables, look-back (run window ± 1 day, 7, 14 or 30 days) and *KQL hunting queries (.kql)*: "they read data and change nothing; the analysis stays in Splunk. Only validated addresses, IDs and tokens enter a query" |
| [![Threat IPs traffic columns](screenshots/50-threat-ips-traffic.png)](screenshots/50-threat-ips-traffic.png) | [![Threat IPs KQL export](screenshots/51-threat-ips-kql.png)](screenshots/51-threat-ips-kql.png) |
| **AI fidelity with S**: the agent address in WAF Detection mode: *Varied payload structure* fired (79 shapes over 120 attack requests, 100 % of values 2–5 bits per character, 9 new shapes right after error responses), "Payload adapts: varied structure (S) in place of rephrasing after blocks (P).", missing: 1-second timestamps, no blocked retries (nothing is blocked in Detection mode), host telemetry; "AI involvement unconfirmed · highest reachable from web logs: medium" | |
| [![AI fidelity with the S line](screenshots/52-investigate-ai-fidelity-s.png)](screenshots/52-investigate-ai-fidelity-s.png) | |
| **Sampled baseline** (0.1.8, section N; a mock Splunk with a week of 5M records, a plain user's quota and a 0.6 GB memory budget): the Baseline card after Build: the Row budget at its maximum (300,000, what this tab holds), the plan ("22 blocks of 30 min ... sampled 5.9 %, 14 of 14 weekday/half-day periods (a time-block sample)"), the Splunk quota line read from the user's roles, the chosen blocks on the week, and *Baseline in use* with the **Sampled 5.9 %** badge and the Python command for the same baseline | **Refused below the minimum**: with the Settings minimum at 90 %, Plan stops before any search: "This tab holds at most 300,000, which is 5.9 % of them, and the best time-block sample is 5.9 %, below the 90.0 % minimum set in Settings. Nothing was fetched.", with *Lower the minimum to 5.9 % (this page only)*, *Memory settings* and *Close* |
| [![Sampled baseline on the Data card](screenshots/53-data-baseline-sampled.png)](screenshots/53-data-baseline-sampled.png) | [![Sampled baseline refused](screenshots/54-data-baseline-refused.png)](screenshots/54-data-baseline-refused.png) |
| **Job panel of a baseline build**: "Slice 5 of 47 · 31,030 of about 299,785 rows · 16 MB", then "about 16 s left" and the rate; Details: searches running against the limit and the role quota (3 searches, 100 MB), records per event, the search job by its own `webprint_ir_...` id, the memory estimate and the sampling warning. Only numbers and fixed words: no address ever appears in the panel | **The sampled badge**: the header pill *Sampled 5.9 %* on a run scored against the sampled baseline, its popover (22 blocks of 30 min, 5.99 % of the window's events, all 14 periods; sessions longer than a block cut at its edges; the quality caveat for 1-3 % samples) and the fixed banner line on every view, which cannot be dismissed |
| [![Job panel of a baseline build](screenshots/55-job-panel-baseline.png)](screenshots/55-job-panel-baseline.png) | [![Sampled badge and popover](screenshots/56-sampled-badge.png)](screenshots/56-sampled-badge.png) |
| **Baseline sample minimum** (Settings): below this share of the window's events the app refuses to sample a baseline (default 2 %, 1-100 %; 100 % turns sampling off); a window that fits the Row budget is always used whole | |
| [![Baseline sample minimum in Settings](screenshots/57-settings-sample-min.png)](screenshots/57-settings-sample-min.png) | |
| **Baseline in slices, one day on** (0.1.9, section O; the mock Splunk, a week of 140,000 events): Plan for baseline "default" over three whole UTC days after a build over the first two: "The window holds about 65,619 records ... the whole window is used (exact). Built in 12 slices of 6 h (UTC). 8 are stored in this browser from a build less than an hour ago; 4 are fetched (about 21,873 rows)"; the Row budget maximum of a sliced build (6,000,000), the whole-UTC-day window hint, "Built exactly from 8 slices" and the Slice cache column | **Resume offer**: a build of "weekly" killed by a page reload after 5 of its 12 slices. After the reload the Baseline card offers "A build of baseline "weekly" stopped after slice 5 of 12 (the tab was closed or reloaded). Resume fetches the remaining 7." with Resume and Discard, and "Load from stored slices" for the finished "default" whose State is not in this tab |
| [![Plan of a baseline built in slices](screenshots/58-data-baseline-sliced-plan.png)](screenshots/58-data-baseline-sliced-plan.png) | [![Resume offer after a reload](screenshots/59-data-baseline-resume.png)](screenshots/59-data-baseline-resume.png) |
| **Job panel of a sliced build**: that 12-slice build of "default" mid-way: "Search 7 of 8", "Slice 9 of 12 (6 h, UTC) · 8 from this browser · 1 fetched"; Details: the carry ("347 rows of open sessions"), the cache and its lifetime, a day-start copy, the searches against the quota. Numbers and fixed words only | **Saved baselines and the slice cache**: the Slice cache column ("12 slices · 9.9 MB · kept 48 h more"), Clear cache, and the Delete dialog: "Delete the saved baseline weekly and its stored slices? The slices hold the window's addresses; they are removed from this browser now." |
| [![Job panel of a sliced baseline build](screenshots/60-job-panel-sliced.png)](screenshots/60-job-panel-sliced.png) | [![Slice cache column and Delete dialog](screenshots/61-data-baselines-cache.png)](screenshots/61-data-baselines-cache.png) |
| **Stored baseline slices** (Settings): how long finished slices are kept after their last use (default 48 h, 0-336; 0 keeps them only to resume a build), the OPFS line ("18.3 MB of slices in 2 baselines · 10.0 GB free") and Clear all stored slices | |
| [![Stored baseline slices in Settings](screenshots/62-settings-slice-cache.png)](screenshots/62-settings-slice-cache.png) | |

## Overview

```
 Azure diagnostic settings ──► Event Hub ──┬──► Splunk (MS Cloud Services add-on) ──► webprint app in the analyst's browser
   Front Door access + WAF                 │                                          (Edge / Chrome; WebGPU, WASM, workers)
   API Management GatewayLogs              │
   App Service HTTPLogs                    └──► webprint consume / watch (Python) ──► reports, alerts, Neo4j graph,
   Application Gateway access + firewall                                              KQL hunting queries
   (+ Defender, Key Vault, Entra, Graph; AKS audit, DNS for marks)
```

| Step | What happens |
|---|---|
| **Parse and redact** | Each record is read in any of the shapes Event Hub delivers (message bodies, split records, Log Analytics exports). Cookies, bodies, subscription keys, query values and secret-like WAF match values are removed at once. |
| **Correlate** | Front Door access and WAF records are joined on `trackingReference`, Application Gateway access and firewall records on `transactionId`; APIM calls on `X-Azure-Ref`; App Service requests by timing; a direct hit on the origin is *origin bypass*. Spoofed `X-Forwarded-For` hops are not trusted. |
| **Sessionise** | Requests are cut into activity sessions per client IP, API key, user, /24 network and origin site. |
| **Fingerprint** | Each session gets a fingerprint of novelty, pace and structure signals (new routes, machine-speed crawling, forced browsing, failed logins, WAF matches that still reached the origin, beacons, agent-framework user agents as client claims...). |
| **Detect** | Fingerprints are embedded and compared with the baseline: **OUTLIER** = unlike anything seen before; **CLUSTER** = near-identical sessions from many networks. |
| **Identify patterns** | A library of 29 known patterns, archetypes (emerging, vanished, drift), request motifs, **campaigns** across days and networks, and **kill chains** that follow a fast automated attack from the web tier to the shell, Key Vault, Entra and Graph. |
| **Triage** | A heuristic analyst scores risk 0–10 and gives a verdict (*likely malicious*, *suspicious*, *benign*) with reasons, ATT&CK techniques and recommended actions. Optionally Claude does the triage. |
| **CISA indicators** | Every record is also matched, before redaction, against CISA's Sigma rule 261455 for the ARTEX framework (TLP:CLEAR; 454 indicators: addresses, domains, hashes, tool names, user agents, banners, command lines, accounts). Only the indicator ids travel with the request. A hit adds the signal `cisa_ioc`, the pattern `cisa_artex_ioc` and a CISA block to the anomaly, campaign and Threat IPs row; weak hits never make an anomaly on their own. |
| **Asset engagement** | Each Azure resource on the request path (Front Door, its WAF, APIM, App Service) against the riskiest addresses and campaigns of the window: whether each one was only *seen*, *denied* (WAF block, 401/403, failed attack) or *got through* (a blocked route then a 2xx, an attack session answered 2xx/3xx, or a CISA indicator on that resource), with a per-resource strip, per-hour series and an exact *other* column. |
| **Threat IPs** | Every client address of the window gets its metrics: first and last seen, days, new against the baseline, requests and bytes, status and WAF mix, successes after a block, sign-ins, attack types with ATT&CK ids, assets and Azure resources touched (subscription, resource group, Front Door, APIM, App Service), spray or focused, time to detect and time to block. The window totals include day-by-day (or hour-by-hour) series. All of it comes from the run's own data only: no history across runs and no threat feed. |

Two ways to run the same engine, with the same results:

* **Splunk Cloud app** (`splunk/`): no server-side code. Splunk runs one search; the browser tab
  does the rest, on the fastest correct path (WebGPU, WebAssembly SIMD, JavaScript workers). It
  passes Splunk AppInspect for Splunk Cloud.
* **Python** (`webprint/`): a command-line tool and Event Hub consumer, parallel and
  memory-bounded for large estates.

## How to use

### A. In Splunk Cloud (the browser app)

1. **Collect the logs.** Install the *Splunk Add-on for Microsoft Cloud Services* and add an
   Event Hub input for the hub(s) your diagnostic settings stream to (sourcetype
   `mscs:azure:eventhub`).
2. **Install the app.** Build `splunk/dist/webprint-<version>.spl` (`cd splunk/ui && npm ci &&
   npm run package`), then *Apps > Manage Apps > Install app from file* (Victoria) or the ACS
   API (Classic). Splunk Cloud vets it on upload.
3. **Point it at your data.** In the app's **Data** tab, *Edit the macros*: set `webprint_index`
   (default `index=azure`) and, if needed, `webprint_sourcetype`.
4. **Build a baseline.** In **Data**, choose one to four weeks of normal traffic, press **Plan**
   (shows how many records the window holds, the Row budget, your Splunk search quota and, for
   a window larger than the tab can hold, the time-block sample it will take), then **Build**.
   A sampled baseline carries a **Sampled N %** badge wherever it is used (section
   [N](#n-baseline-at-scale-quotas-and-sampling)).
5. **Tune** (optional): press **Tune**, then **Apply suggested threshold**.
6. **Analyse** a live window (default: the last whole hour). Tick **learn** to fold it into the
   baseline afterwards.
7. **Read the results.** Start in **Overview**, then open **Anomalies** (click a row for the
   session panel; **Open raw events in Search** jumps to the Splunk events). Use **Patterns**,
   **Campaigns** (open a campaign for its kill chain) and **Graph** to see how sessions connect
   (**Save image (PNG)** saves the graph as drawn at up to 8K).
   **Threat IPs** ranks the client addresses of the window (risk, requests, days, new or
   returning, assets, attack types with MITRE ATT&CK ids, time to block), with totals,
   per-day trends and the Azure resources targeted (filter by subscription and resource group);
   a row opens **Investigate** with that address's metrics. **Assets** shows, for each Azure
   resource, which risky addresses and campaigns reached it and how far they got (see
   [F](#f-asset-engagement)).
8. **Configure** (optional): in **Settings**, or by dropping the config JSON on **Data**: your
   Front Door backends, APIM VIPs, trusted proxies, known scanners, sensitive routes and
   threat-intel ranges.
9. **Export and import.** In **Data**, the Source card exports the open run (*Report JSON*,
   *Results JSONL*, *CSV*) and the Runs list has an *Export* button on each run; drop an exported
   report on the same card to reopen it (read-only). Baselines export from the Baseline card.

While a job runs (Plan, Build, Analyse, Analyse one IP, Tune, the demo), the panel at the
bottom right shows what it is doing: the stage ("Fetching from Splunk", "Building sessions",
"Classifying sessions" …) as "Step n of m", rows or sessions done out of the total (a `~` marks
the plan's estimate), the rate and, once it can be known, the time left in that stage, the
Splunk search job, and warnings such as sampling or retried slices. While a baseline fetches,
it reads "Slice 7 of 18 · 412,000 of about 1,046,000 rows · 236 MB" with the time left and
the rate below, and Details adds the searches running against your quota, queued searches,
waits ("Splunk busy"), retries and split slices. **Details** lists every
stage with its time and count (stages a run without a baseline does not need are shown as "not
run (no baseline)"). **Cancel** stops only that job. When it ends the panel keeps a summary
("Done in 41 s · 5,120 sessions · 12 flagged") until you close it.

Permissions, Edge settings, sizing and troubleshooting are in
[splunk/README.md](splunk/README.md).

### B. From the command line

```bash
pip install -e .[fast]
webprint synth --out wp_demo                     # or use your own exported logs
webprint baseline wp_demo/baseline.jsonl wp_demo/baseline_extras.jsonl \
    --state wp_demo/state --config wp_demo/config.json
webprint tune --state wp_demo/state --apply
webprint detect wp_demo/live.jsonl wp_demo/live_extras.jsonl --state wp_demo/state \
    --report wp_demo/live.report.json            # exit status 2 = anomalies found
webprint patterns show --state wp_demo/state --campaigns   # campaigns and kill chains
```

Add `--progress` (on by default when stderr is a terminal; `--no-progress` turns it off) for
`WEBPRINT_PROGRESS` JSON lines on stderr: the step, done / total, unit, rate, an ETA when it can
be known, warnings and counts, and a summary line at the end. stdout and the files written do
not change.

The report's `ips` block holds the Threat IPs metrics (rows for every anomalous address and the
500 busiest others, the rest summed in `other`), and `detect` prints a short "Top threat IPs"
section after the anomalies. Since `ips` version 4 each row also carries its **time lapse**
(`rows[].timeline`: requests by status and WAF action, sessions started and active, anomalous
sessions, the attack tier and execution, bucket by bucket from the address's first to its last
session; at most 400 buckets a row and 40 000 points a report, the rest marked
`timeline_omitted`).

Input can be Event Hub message bodies, NDJSON, JSON arrays, Log Analytics exports or the hourly
`PT1H.json` files Azure archives to storage, gzipped or not. What the demo finds is in the
[quick start](#quick-start) below.

### C. Live from Event Hub

```bash
pip install -e .[eventhub,fast]
webprint watch --namespace mynamespace.servicebus.windows.net --eventhub afd-logs \
    --consumer-group webprint --state state --every 300 --report-dir reports
```

`watch` consumes, and every 5 minutes runs detection on what arrived and writes a report.
Build the baseline first (`webprint consume` for two to four weeks, then `webprint baseline`).
Set-up of diagnostic settings, consumer groups and roles is in
[Connecting to Event Hub](#connecting-to-event-hub).

### D. Investigate one IP

There are two ways to ask "what do we know about this address?":

* **Search** looks an address up in the results that are already open. It computes nothing new.
* **Analyse one IP** (a *targeted run*) analyses only that address, or a range, over any window
  against the existing baseline. Splunk returns only the rows that can belong to it, so it costs
  a fraction of a full window.

In the app:

1. **Search.** Type an IP, a CIDR (`203.0.113.0/24`, `2001:db8:5::/64`) or an entity
   (`ip:203.0.113.150`) into the search box in the header (`/` focuses it, `Escape` clears it)
   and press `Enter`. The **Investigate** tab lists the matching sessions, with their verdicts,
   campaigns and kill chains, the sessions of the same /24 (/64), and links to the graph and to
   the raw events in Search.
2. **Analyse one IP.** In **Data**, the **Analyse one IP** card takes up to 16 addresses or
   ranges (IPv4 /16 or narrower, IPv6 /48 or narrower) and a From/To window. Press **Analyse**.
   **Use baseline** is on when a baseline is loaded; turn it off (or start with no baseline) to
   analyse the address from the window alone.
   Investigate offers the same with *Analyse this IP over a longer window*.

[![A targeted run of 203.0.113.150 open in Investigate](screenshots/11-investigate-ip.png)](screenshots/11-investigate-ip.png)

In the docker end-to-end test, the targeted run of `203.0.113.150` over the live day fetched 3 253
of the day's 56 185 rows and took 1.6 s against 16.7 s for the whole day; its report equals the
Python engine's (`ir run --target-ip`) byte for byte.

On the command line, add `--target-ip` to `detect` (repeatable; commas allowed):

```bash
webprint detect wp_demo/live.jsonl wp_demo/live_extras.jsonl --state wp_demo/state \
    --target-ip 203.0.113.150 --report wp_demo/ip.report.json
```

Without a baseline, analyse the address from the window alone (`--no-baseline` needs
`--target-ip`, takes its settings from `--config` and never reads or writes a state):

```bash
webprint detect wp_demo/live.jsonl wp_demo/live_extras.jsonl --config wp_demo/config.json \
    --target-ip 203.0.113.150 --no-baseline --report wp_demo/ip.cold.report.json
```

Nothing is compared with past behaviour, so there is no outlier score, no seen-before and no
novelty, and only a strong attack match (an attack pattern or a threat indicator) flags a session;
a benign or weak pattern match does not (0 flagged is possible; every session is in the report's
`results`).

For IR files, `python -m webprint.ir run ... --target-ip 203.0.113.150` analyses the live input
only (add `--no-baseline` and drop `--baseline` to run without one), and `python -m webprint.ir fetch ... --target-ip 203.0.113.150` pulls only the target's web
rows from Splunk (the extra sources are pulled in full).

What a targeted run gives:

* **The target's own sessions are judged against the baseline as in a full run.** Their
  patterns, verdict and the kill chain of their campaign (for example ARTEX's full chain from
  the web through Entra, Defender, Key Vault and Graph) are those of the full run. Their outlier
  score and rarity signals can differ slightly (the last point below).
* **The client address is the one the engine trusts.** It is the Front Door socket address, the
  trusted X-Forwarded-For hop or the App Service client. A forged `X-Forwarded-For` or `clientIp`
  can neither pull another client's traffic in nor hide the target's. Requests that only *claim*
  the target are counted as spoofed claims.
* **Some results need every client, so they are not evaluated:** clusters, emerging and vanished
  archetypes, drift and archetype status.
* **Some are partial, computed over the target and the baseline only:** campaign membership,
  shared motifs, related sessions, the distributed-scan and WAF-then-success marks, and the
  popularity of routes and client software among live clients. Because of that last one, a
  route or client family that other live clients share can read as rare.
* **A targeted run never learns and never changes the state.** `--learn` with `--target-ip` is
  an error.
* **Without a baseline** (`--no-baseline`, or "Use baseline" off in the app), the run says what
  it did not compare: `report.target.baseline` is `"none"` and `without_baseline` lists the
  outlier score, seen-before, novelty, rarity and the other comparisons with past behaviour.
  Those fields are `null` ("not compared"), never "new".

The report has a `target` block that names the CIDRs, the window, the request counts and what
was not evaluated or is partial. In the app, a banner on every tab says the same.

### E. Threat IPs

The **Threat IPs** tab (between Campaigns and Assets) and the report's `ips` block describe every
client address of the analysed window. The address is the one the engine trusts (the Front Door
socket address, the trusted X-Forwarded-For hop or the App Service client), as in Investigate.

[![The Threat IPs tab on the docker estate](screenshots/14-threat-ips.png)](screenshots/14-threat-ips.png)

What the tiles mean:

| Tile | Meaning |
|---|---|
| Unique IPs | client addresses with at least one request in the window (addresses with fewer than 3 requests are counted but get no row) |
| Likely malicious | addresses whose worst anomaly the analyst judged *likely malicious* (the *suspicious* count is under it) |
| New vs baseline | addresses the baseline never saw, neither the address nor its /24 (/64); *returning* = seen in the baseline, *new in known net* = only its /24 (/64) was |
| Requests | all requests of those addresses |
| WAF blocked | share of requests the WAF blocked ("no WAF logs" or "WAF in detection mode" when that applies) |
| Malicious blocked | likely-malicious addresses the WAF blocked at least once, out of all likely-malicious ones |
| Median time to block | over the blocked likely-malicious addresses: first malicious request to the first WAF block |
| Median time to detect | first seen to the first request that carries a detection signal (a probe, exploit or post-exploitation step, or a block): how long the address looked normal |
| 2xx/3xx after a block | requests answered 2xx/3xx (status-inferred) after the address's first WAF block, and from how many addresses |

Each tile shows its change against the previous day, or for a window inside one UTC day the
change between the window's first and second half (no change is shown in a targeted run). The series under the tiles are per hour
for windows of up to two days, else per day. The top-IP table (risk, verdict, requests, days,
baseline class, assets, attack types with MITRE ATT&CK ids, time to block, bytes) lists every
anomalous address and the 500 busiest others; the rest are summed and the tab says how many.
A row opens **Investigate** with a **Metrics** card for that address, including the Azure
resources it reached and an *Open in Azure portal* link for each well-formed resource id.
*Spray* means at least 50 distinct paths and either 10 or more paths a minute or 3 or more hosts;
anything else is *focused*. The charts show attack types, the outcome per attack type (blocked,
failed, answered 2xx/3xx: status-inferred, not proof of success), the targeted assets, the Azure resources targeted (filter by subscription
and resource group; the filter applies to the table as well) and engagement (duration,
baseline mix, spray against focused, attribution: requests from a trusted client address
against those known only from a forwarded-for header).

[![The Metrics card of 203.0.113.150 in Investigate](screenshots/15-ip-metrics.png)](screenshots/15-ip-metrics.png)

Everything is computed only from the data submitted to the run, plus the baseline for "seen
before", plus, inside Splunk with Splunk context turned on, what Enterprise Security knows
about the addresses (section H). Not included: history across runs (each run stands alone),
reputation feeds other than ES threat intel, response and ticket metrics (time to acknowledge
or close, SOAR), and outbound traffic. Geo and ASN appear only when a MaxMind database is
configured. In a targeted run, the rows and totals cover the targeted addresses only and the
population numbers are marked partial.

**Time lapse of one address.** Each Top IPs row has a *Time lapse* button (also on Investigate,
as a card under Metrics, and in the Graph's node panel for a client address or its session). It
plays the address's activity bucket by bucket: requests by status with the WAF-blocked line, WAF
actions, its sessions as bars in lanes of attack tier, the events of the row (first malicious
request, detection, first WAF block, CISA indicators, the campaign's kill-chain stages, ES
notables in Splunk) and the Azure resources it reached. The bucket size follows the address's
span (1, 5 or 15 minutes, 1 hour, 1 day) and can be made coarser. A session counts in the bucket
it started in. Step, play and pause by keyboard; a Table view lists every bucket and downloads as
CSV. The link (`#ips?tl=<ip>`) reopens it, and only an exact, valid address is accepted. Reports
from before this version show a lower bound from the sessions they hold, marked "≥".

[![The time lapse drawer of 203.0.113.150 over Threat IPs](screenshots/37-threat-ips-timelapse.png)](screenshots/37-threat-ips-timelapse.png)

**High fidelity.** The *High fidelity* preset in the **Show** control keeps the addresses with
at least two independent strong evidence families (DESIGN.md 30). Each piece of evidence
feeds at most one family:

| Family | Strong when | Never counts |
|---|---|---|
| `listed` (external listing) | threat intelligence: the static threat list, WEB-031, Splunk `ip_intel`, ES threat activity (the same rules as the allow-list conflicts); or CISA hits on the connecting address (category `ip`, attributed, not shared egress, not authorized) or its JA4 fingerprint (high or medium confidence) whose strength, recomputed over those two categories only, is strong (a high-confidence hit, or medium hits in both). The vendored CISA table has only low-confidence `ip` and medium `ja4` indicators, so a CISA hit alone never makes this family strong: in practice it comes from threat intelligence | CISA hits in client-written categories (user agent, string, query, header, tool, ...): they are the same request text as the web evidence |
| `telemetry` (post-compromise) | one of the address's own anomalies has an outcome confirmed by host telemetry | a full kill chain alone (campaign context), any status code |
| `web` (web attack evidence) | high attack tier from at least 2 distinct attack signals that are not claims, CISA, threat intel or kill-chain derived, verdict likely malicious, and likely malicious on the web evidence alone (the risk score recomputed without the CISA, threat-intel and campaign kill-chain or success factors) | the verdict alone, user agents, a verdict reached only through a listing or host telemetry |

A note gives "N of M listed addresses have at least two independent strong signal families (K
have one)". The **Why** column shows the families as chips, with the reason lines in the cell's
title and in *Why each address qualifies*; *How High fidelity is chosen* lists the rules and
caveats. Allow-listed addresses without a conflict stay hidden, as in the ranking. The preset
combines with the text, attack, resource and ES filters. The AI state is shown in the **AI
fidelity** column for information and is never a selection criterion. The demo run has one
High-fidelity address, `203.0.113.150` (telemetry and web; its CISA hits are a string and a
user agent, so they are not counted as a listing), and 33 with one family.

Three exports (a file download; the app writes nothing to Splunk):

* **CSV** (`<run>.hifi_ips.csv`): the address, families, reasons, verdict, attack tier, risk,
  requests, first and last seen, campaigns, allow-list mark, AI state (information only) and a
  `blocklist` column (`yes` or why the address is kept off the IP list).
* **IP list (.txt)** (`<run>.hifi_ips.txt`): one address a line, block-list ready. It never
  holds private, loopback, CGNAT or other non-global addresses, trusted proxies, allow-listed
  ranges, probe sources, shared egress or shared (NAT) addresses, or any allow-listed address,
  even one in conflict.
* **Splunk lookup (.csv)** (`webprint_hifi_ips.csv`): `ip`, `webprint_hifi`,
  `webprint_families`, `webprint_reason`, `webprint_verdict`, `webprint_first_seen` and
  `webprint_last_seen` (epoch seconds) and more. Upload it under **Settings → Lookups → Lookup
  table files**, then for example:

  ```
  `webprint_index` `webprint_sourcetype`
  | spath output=client_ip path=properties.clientIp
  | lookup webprint_hifi_ips.csv ip AS client_ip OUTPUT webprint_reason webprint_families
  | where isnotnull(webprint_reason)
  | stats count BY client_ip webprint_families webprint_reason
  ```

  Do not register it as an ES threat-intelligence source: the next run would count it as a
  listing.

[![Threat IPs with the High fidelity preset](screenshots/44-threat-ips-high-fidelity.png)](screenshots/44-threat-ips-high-fidelity.png)

The **AI fidelity** card in Investigate is the per-address reason list: the state and ceiling
("AI assistance suspected (low, behaviour only) · highest reachable from web logs: medium", or
"AI involvement unconfirmed · ..."), then *Fired*, *Not fired or contradicted* and *Missing
data*, each item with a state word, the corroborators, the `adaptive` precondition, the next
step ("Medium needs one external corroborator, one of: ...") and the High fidelity line. The
Anomalies session panel has the same evidence for one session under *Reaction to failures*.

[![The AI fidelity card of 198.51.100.160](screenshots/45-investigate-ai-fidelity.png)](screenshots/45-investigate-ai-fidelity.png)

From the command line:

```
webprint ips --report live.report.json --high-fidelity
webprint ips --report live.report.json --high-fidelity --format txt --out block.txt
webprint ips --report live.report.json --high-fidelity --format lookup --out webprint_hifi_ips.csv
webprint ips --report live.report.json --ip 198.51.100.160 --ai-fidelity
```

The last one prints, on the demo report:

```
AI fidelity of 198.51.100.160: AI assistance suspected (low, behaviour only); ceiling medium with these data.
  Fired: think: Median pause 2-4 s after 67 WAF blocks or 403s; 78% in 1-10 s; CV 0.618; under 1 s: 91% of reactions to successes, 22% after failures.
  Fired: rephrase: Rephrased 17 of 33 blocked attempts on 5 routes (10 re-encodings, 0 replays).
  Fired: follow: Added a new parameter after 6 of 6 revisited request-shape errors (74 errors).
  Missing data: no_host_telemetry: AI tooling recorded needs Defender process telemetry (mde_proc) joined to the campaign; none joined for this address.
  Missing data: no_external_corroborator: Reaction signals fired, but no external corroborator: behaviour alone supports AI assistance suspected at low at most.
  Corroborators: none (absent: intel, campaign, analyst, ja4).
  Adaptive automation: high.
  Next: Medium needs one external corroborator, one of: CISA-listed address on the direct peer; AI tooling recorded on the campaign by host telemetry; analyst label; CISA-listed TLS fingerprint (JA4), not common in the run.
  ...
  Observed client behaviour; not proof of AI involvement.
```

### F. Asset engagement

The **Assets** tab (between Threat IPs and Graph) and the report's `assets` block answer one
question per Azure resource: *which risky clients reached it, and how far did they get?*

[![The Assets tab on the docker estate](screenshots/19-asset-engagement.png)](screenshots/19-asset-engagement.png)

**Rows** are the resources on the request path, in request order: Front Door profiles, a *WAF
on <profile>* row per profile (derived from the Front Door WAF verdicts; a WAF policy row
holds WAF records that no access log joined), APIM services, App Service sites, then other resources. Each row's
strip shows its addresses (and *thin* ones, under 3 requests), anomalous addresses, % blocked,
% 401/403, addresses blocked then answered 2xx, distinct paths (`~` when estimated) and a 0-100
risk relative to the run. Rows link to the Azure portal when the resource id is well formed.

**Columns** are the riskiest addresses and campaigns of the run (at most 128; a campaign with
many members collapses into one column such as `K0015 ×40`), ordered by their highest risk.
By default every column is shown, anomalous or not; the *Anomalous or CISA IPs only* checkbox
(unchecked whenever a run opens) narrows them. Everything
else is summed in an exact **other** column (its numbers are the row's totals minus the shown
cells, so they never depend on scrolling).

**Cells** have three outcomes:

| Outcome | When |
|---|---|
| Seen (grey) | requests reached the resource, none blocked or failed |
| Denied (amber) | a WAF block, 401/403, a WAF detection, a failed attack, or a 2xx/3xx after a block (▲) |
| Got through (hatched red) | a route the WAF blocked that then answered 2xx/3xx here (status-inferred), an attack session answered 2xx/3xx here, or a CISA indicator that qualified on this resource (◆; ◇ marks a weak, blocked or authorized hit that does not count). When the indicator is the only reason the cell reads **IOC reached (CISA)**: the indicator request was not blocked, whatever its status |

The inner square is the metric (requests, distinct paths or WAF blocks) in five log steps; `−`
marks more than 10% 5xx. Click a cell (or press Enter on it) to pin its **detail**: why it has
that outcome, status classes, WAF rules, ATT&CK techniques, CISA hits, addresses by outcome,
first and last time, hosts ("and more" past five; Investigate then opens on all hosts), and three actions: **Investigate** the address on these hosts only,
its **Threat IPs row** (filtered to that address), **Open in Azure portal**. Clicking *other* opens Threat IPs filtered to
that resource (WAF rows: to its Front Door profile with blocks).

[![A pinned cell in the Table view](screenshots/21-asset-detail.png)](screenshots/21-asset-detail.png)

**Keyboard and screen readers:** use **Table** (the link *Keyboard / screen reader: use Table*
skips to it). It is a grid with one tab stop, arrow keys and a full label per cell. The chart
also takes arrow keys, Home/End and Enter, and a polite live region reads the focused cell.
Forced-colours mode opens the Table. **Find column** jumps to an address or campaign, or says
that it is in *other*.

**Notes and limits.** Per-layer sums are not additive: a request that reached App Service
through Front Door counts on both rows. When APIM forwards a Front Door request to an App
Service site, the site is credited to the client address of the Front Door request, also when
the APIM call itself is in a subscription-key session. Report caps (12 rows per layer, 128 columns, 1,000 cells) are logged with how many
were dropped and the tab names them. In a targeted run the columns are the target's addresses,
the filter starts off and risk is relative to the targeted addresses. `assets_enabled: false`
in the config gives `report.assets = null` and the tab says so (it saves memory on very
high-cardinality windows: [splunk/PERFORMANCE.md](splunk/PERFORMANCE.md#asset-engagement-reportassets-memory-in-the-browser-fold)).

### G. CISA ARTEX indicators

webprint carries CISA's Sigma rule **261455 r1v1, "Detects ARTEX Framework IOCs and TTPs"**
(TLP:CLEAR, published by CISA; vendored unmodified in `rules/sigma/cisa/261455/` with its
sha256 and provenance; see [NOTICE](NOTICE)). The rule is data: webprint compiles its keyword
lists into an indicator table (`c261455`, 454 indicators) and matches that table against the
log fields it already reads. Nothing is ever fetched from or sent to the listed addresses or
domains, and no rule text reaches a prompt.

**Where it is matched.** Matching runs on the raw record, before redaction, and only the
indicator ids (`c261455:<n>`) are kept: in the IR slot `f29` (the SPL macros `webprint_cisa_web`
and `webprint_cisa_extras` compute the same cell in Splunk), in the item field `ioc`, and in the
redacted record's key `webprintCisa`. Values never travel.

| Source | Fields matched |
|---|---|
| Front Door access log | request URI, user agent, host, referer, origin URL, backend host, SNI, `sslJa4`; socket and client IP |
| Front Door WAF log | request URI, host, `details` (match values); socket and client IP |
| API Management | url, backend url, user id, last error, the User-Agent / Referer / Origin / Host / X-Forwarded-Host / X-Forwarded-For headers it logs, Authorization and Cookie (only needles of 16+ characters); caller IP and forwarded hops |
| App Service | URI stem and query, host, user agent, referer, user name, cookie; client IP |
| Defender process events | command lines, file names and paths, account names, version info, image hashes; remote-session IP and device |
| Entra sign-in and audit | UPN, display names, user agent, app and resource names, device detail; initiator, targets, details; the sign-in or initiator IP |
| Graph activity | request URI, user agent; IP |
| Key Vault | identity, client info, request URI, id; caller IP and the token's `ipaddr` claim |

`resourceId` is never matched. Text is folded ASCII A-Z plus the two characters Splunk's
caseless search folds onto ASCII (U+212A KELVIN SIGN as k, U+017F LONG S as s), so the browser,
Python and the SPL macros give the same ids for every record (checked on the docker Splunk,
`splunk/docker/RESULTS.md`). Addresses get a role: **attributed** (`@`) when the listed
address is the one the engine trusts for the request (the Front Door socket address, a trusted
forwarded hop, the App Service client, the sign-in IP), **claimed** when it appears only in a
spoofable field (a client IP or X-Forwarded-For hop the engine does not trust), and **shared
egress** when the indicator is a Cloudflare / WARP address that many unrelated users share
(`c261455:131`, `:138`, `:139`, `:140`).

**Strength and what to do with it.**

| Strength | When | Typical action |
|---|---|---|
| strong (red) | a high-confidence indicator (an ARTEX user agent or tool, a file hash on a host, a ZQAgent command line), the keywords_3..7 clause, or medium hits in two or more categories | block and hunt: the session's verdict and the campaign carry it |
| medium (amber) | a medium indicator (a listed domain, a generic command line, a listed address mentioned in text) or the keywords_1 + keywords_2 clause | corroborate first; webprint caps the risk at 6 unless behaviour, a kill-chain stage or a second category agrees |
| weak (grey) | only a low-confidence indicator (the bare word "ARTEX", `zammad`) or only an address role | never an anomaly on its own; an attributed non-shared address adds +2 risk |

False positives to expect: the word **ARTEX** (`c261455:315`) also names companies, products
and pacemaker models, and `zammad` (`:432`) is a real helpdesk product; both are always weak.
A listed Cloudflare address is shared by many users, so the badge says *shared* and the analyst
warns against blocking it. Tool names are matched as whole tokens, so `artex-pacemaker` or
`SmartEx/1.0` do not hit. In a 1 000 000-record benign corpus there were no hits; in a
near-miss corpus built to provoke them, only weak `:315` hits.

**In the UI.** A **CISA IOC** badge (red, amber or grey with a 3-bar icon; `@` attributed,
*shared* chip, dashed outline when only claimed, struck through when authorized) appears in
Anomalies (filter *CISA IOC*), Investigate, Campaigns and Threat IPs (tile **CISA ARTEX indicator**,
which filters the table; a second control narrows by strength or role). The session panel's
**CISA ARTEX indicators** section lists each id with its list, category, value (as text),
confidence and sources, and links the id to the rule on github.com/cisagov. **Settings >
Detection rules: CISA indicators** shows the rule's provenance (rule id, TLP, author, dates,
file sha256, table digest), the coverage matrix and the not-observable list, the run's status
(`on`, `off`, or `partial` with the reason, e.g. IR files from an older version), and turns
matching on or off for the next analysis (off also switches the Splunk searches to the
`_nocisa` macros).

| Threat IPs, CISA filter | Session panel | Settings rule card |
|---|---|---|
| [![Threat IPs filtered to CISA ARTEX indicator matches](screenshots/16-cisa-threat-ips.png)](screenshots/16-cisa-threat-ips.png) | [![The session panel's CISA ARTEX indicators section](screenshots/17-cisa-session.png)](screenshots/17-cisa-session.png) | [![Settings, Detection rules: CISA indicators](screenshots/18-cisa-rules.png)](screenshots/18-cisa-rules.png) |

**Cost.** In Splunk the indicator match adds about a third to the web IR search (live day 14.7-15.0
s against 10.7-11.3 s) and about 0.2 s to the extra-source search; in the browser engine it is
within noise. See [splunk/PERFORMANCE.md](splunk/PERFORMANCE.md#cisa-artex-indicators-table-c261455fceb8a6c854a-overhead).

**Not observable in these logs** (so a clean report is not a clean bill of health): favicon
mmh3 hashes and console banners (response bodies are not logged; banners match only if echoed),
git commit SHAs outside URLs and command lines, JA4 except Front Door's `sslJa4` where logged,
files written but not executed (needs DeviceFileEvents), other host artefacts (registry, cron),
destination addresses and domains of C2 or DNS-log callbacks (no DNS, proxy or flow logs; only
mentions), request bodies, the agent runtime's own keywords_2 strings, and the header names
`X-ARTX-KEY` / `ARTX-AGENT` unless a log carries them. To log those header names, add a
log-only Front Door WAF custom rule that matches them, or add them to the APIM diagnostic
setting's logged headers.

**Suppress or authorize.** In the config (Settings, a dropped config JSON, or `--config`):

```json
{
  "cisa_suppress":   [{"id": "c261455:432", "sources": ["app"]}],
  "cisa_authorized": [{"cidr": "198.51.100.0/24", "ua": "ARTEX-agent", "until": "2027-01-31T00:00:00Z"}]
}
```

`cisa_suppress` silences an id (for the listed sources, or everywhere without `sources`); the
suppressed count is reported. `cisa_authorized` marks an approved ARTEX test: matching sessions
from the `cidr` (or the `identity`), optionally with that user agent and until that ISO time,
stay visible but are struck through, get no risk from the match and are explained as
"Authorized ARTEX testing". A `ua` alone is rejected. `cisa_rules: []` (or `--no-cisa`) turns
matching off.

**Importing a newer CISA rule.** When CISA publishes a new revision:

1. Download the raw rule into `rules/sigma/cisa/261455/` (or a new `rules/sigma/cisa/<id>/`),
   unmodified, and update `provenance.json` (URL, ref, retrieval date, sha256).
2. `python -m webprint.rules check` lists every free-form value that has no reviewed entry in
   `overrides.yaml`; add each with its category, mode (`token` for tool names) and confidence.
3. `python -m webprint.rules compile --keep-ids <the previous table JSON>` writes the table
   (`webprint/rules/compiled/`), the browser copy (wp-r18-v1 encoded) and `macros.conf`, keeping the ids of values
   that did not change; `python -m webprint.rules vectors` re-runs the frozen vectors
   (`--accept --write` once a changed expectation is reviewed).
4. Rebuild and redeploy the app (`cd splunk/ui && npm run package`). Reports name the table by
   its digest (`c261455@<digest12>`); IR or redacted records written with another digest are
   re-evaluated or reported as `partial`.

### H. Splunk context (Enterprise Security)

Inside Splunk Web the app can show, for the addresses a run lists in Threat IPs, what
Enterprise Security already knows: notables that mention them, the ES risk index, ES threat
matches and the ES threat-intel collection of IP indicators (ip_intel). It is off by default;
turn it on in **Settings → Splunk context** and press **Check now** to see what your role can
read. The app installs nothing and declares no dependency on ES.

1. **Only threat intel is scored.** In feed mode (the default) the ip_intel entries that pass
   the blast-radius guard join the run's `threat_ips` list for that run only, so WEB-031 fires
   on them as on the static list; their verdict cells carry a **TI** tag. Notables, risk and
   threat matches are display only: they never change a score, a verdict or a baseline.
2. **The guard.** Ranges must be global, at least /16 (IPv4) or /32 (IPv6), have a weight of
   at least 1 and be neither disabled nor expired. A range that matches more than max(256, 1 %)
   of the window's addresses is dropped, and if ranges alone would add 500 addresses and over
   5 % of the window, none is fed. Exact listings are always fed.
3. **What is searched.** A few REST probes, one ip_intel pre-pass before the analysis, and
   after it chunked searches (250 addresses, two at a time) over the notable macro, the risk
   index and optionally the threat_activity index for up to 2 500 scope addresses over the
   look-back (90 days). Only strictly validated addresses and CIDRs are written into SPL. The
   searches run as you: the addresses appear in `_audit` and in your search history. No other
   host is contacted.
4. **What is shown and kept.** The Threat IPs tile, an *ES context (not scored)* column, an ES
   filter, a gap list and the Investigate panel. A source your role cannot read shows "–" with
   its reason, never 0. Owners are stored only as *unassigned*, *you* or *assigned*, never as a
   name. Splunk strings are shown as plain text and treated as data. The report export
   includes the context only when *Include ES context* is ticked.
5. **From the command line.** *Download context input* on the Threat IPs status chip saves the
   raw input; `python -m webprint.ir run --context-input FILE` gives the same report as the
   browser, byte for byte.

[splunk/README.md](splunk/README.md#splunk-context-enterprise-security) lists the minimum role
and every search; DESIGN.md section 28 has the design. It was tested against a stand-in ES app
in the docker end-to-end test, not against a live Enterprise Security site.

[![Splunk context in Threat IPs](screenshots/22-context-threat-ips.png)](screenshots/22-context-threat-ips.png)

### I. IP allow-list

The IP allow-list holds addresses you trust (a contracted scanner, a partner NAT range, a
monitoring service), each with a reason and an optional expiry. Allow-listed addresses are
**still analysed and shown**, marked *Allow-listed*, with their true scores. Their findings
stay out of the verdict totals, the Threat IPs ranking and the alerts (the exit code of
`webprint detect`). An allow-listed address that hits a CISA indicator, threat intelligence or a
full kill chain is **never hidden**: it is reported as a conflict.

1. **Formats.** One file works everywhere: CSV with a header (`ip,reason,expires`; `cidr`,
   `address` or `net` also name the address column), plain text (`203.0.113.7 expires=2027-01-31
   # reason`, one per line, `#` comments) or JSON (`{"version": 1, "entries": [{"ip": ...,
   "reason": ..., "expires": ...}]}`). Entries are exact IPv4/IPv6 addresses or ranges of at
   least /16 (IPv4) or /48 (IPv6), with no host bits; ranges wider than /24 or /64 get a
   warning. Expiry is a UTC date (the end of that day) or `YYYY-MM-DDTHH:MM:SSZ`.
2. **Expiry is checked against the run's window end**, never the clock, so an old report
   re-opened later gives the same result.
3. **From the command line.** `webprint detect ... --allowlist allow.csv` (repeatable).
   `webprint allowlist check FILE` validates a file (errors per line, the entry count and its
   sha256; `--config` warns about entries that `allow_cidrs` makes useless), `webprint
   allowlist export FILE --to csv|txt|json` writes the canonical file (CSV cells are
   formula-escaped), `webprint allowlist apply --report IN --allowlist FILE --out OUT`
   re-applies a list to an existing report (no list removes the marks), and `webprint allowlist
   diff OLD NEW` shows what an import would add, change or remove.
4. **In the Splunk app.** **Settings > IP allow-list** lists the entries with their reason,
   expiry and how many findings each one hides in the open run; add, edit or remove an entry
   there. **Import...** (or a `.csv`, `.txt` or `.json` file whose name contains *allowlist* or
   *whitelist* dropped on **Data**) shows a preview first: the errors per line (Apply stays
   disabled until there are none), what would be added, changed and removed, and a choice of
   **Merge** or **Replace**. **Export** writes CSV, text or JSON, the same bytes as `webprint
   allowlist export`. On **Threat IPs** and in **Investigate**, *Allow-list this IP* asks for a
   reason and an expiry (the exact address, or its /24 or /64) and says how many findings it
   would hide, or that it would be a conflict. Threat IPs, Anomalies, Overview and Graph hide the
   allow-listed findings by default; *Show allow-listed* (on each of them) brings them back,
   greyed and marked.
   Conflicts are listed in a banner. The list is kept with the engine's own storage in the
   browser (never `localStorage`) and is applied to the runs open in the tab; imported reports
   keep the marks they were saved with. Removing every entry gives back the exact report of a
   run without a list. Screenshots 40 to 43 above show the card, the import preview, an
   allow-listed row in Threat IPs and the conflict banner on the demo run (made with
   `node test/browser/shots_allowlist.cjs` in `splunk/ui`).
5. **Not `--allow-file`.** `--allow-cidr` / `--allow-file` (`allow_cidrs`) mean *never analyse*
   (monitors and probes), and `--known-scanner` caps the score during analysis. The IP
   allow-list keeps the analysis and the score and hides only the findings, with a reason.

DESIGN.md section 29 has the design.

### J. Application Gateway

Webprint reads the Application Gateway access log and its WAF (firewall) log in every shape
Azure writes them: the Event Hub and storage categories `ApplicationGatewayAccessLog` and
`ApplicationGatewayFirewallLog` (also in `AzureDiagnostics`), and the Log Analytics tables
`AGWAccessLogs` and `AGWFirewallLogs`. `webprint detect`, `baseline`, `ips` and the Splunk app
pick them up with no new flag; `--category` limits the web categories (default
`afd,waf,apim,app,agw,agwf`).

1. **Join.** Each access row is joined to its firewall rows on `transactionId`. Firewall rows
   without an access row become a WAF-only request. The Data view gives the join rate.
2. **Detection mode is not blocking.** In Detection mode the WAF writes `Matched` and `Detected`
   rows: it records what it *would* have blocked and lets the request through. Webprint folds a
   `Detected` row exactly like Front Door's detection-mode block: the request is **not** blocked,
   and a match, a 403 or a 500 is never counted as a success. An explicit `Blocked` row (Prevention
   mode) blocks; the access row's `WAFMode` fills in rows without an explicit action. The Data
   view says "Detection: matches were not blocked" when most rows are in Detection mode, and the
   catalogue row `AGW-001` documents the case.
3. **Whole seconds.** Application Gateway logs timestamps in whole seconds. Signals that need the
   order of requests within a second (the pause after failures, concurrency, sub-second tempo)
   are reported as *missing: coarse timestamps*, never guessed; reaction pairs inside one second
   are left out. The Data view says so.
4. **Behind Front Door or a proxy.** `clientIP` is the TCP peer: behind Front Door (or a
   `--trusted-proxy`) it is that proxy, and the access log carries no X-Forwarded-For. Such rows
   are profiled per site (`origin:`), never as an attacker address. App Service behind
   Application Gateway: list the gateway subnets in the config field `agw_subnets`.
5. **Redaction.** The query, both URL fields and the matched data (`DetailedData`) are redacted
   at parse time like Front Door's; password-like match values become `***`, and the rule message
   (which quotes the value) is never read.
6. **Sign-in guessing answered 200.** Many sign-in pages answer a wrong password with 200. The
   `credential_stuffing` signal also fires (tag `login_post_repeat`) on 30 or more POSTs to a
   login route, nearly all answered 2xx with near-constant sizes, at 10 s or less apart.
7. **Splunk mapping.** Event Hub data keeps `mscs:azure:eventhub`. A Log Analytics export indexed
   under another sourcetype works by repointing `webprint_sourcetype` (splunk/README section 3).

A synthetic estate to try it: `webprint synth --scenario agw-artex --out agw_demo` (three
baseline nights and one attack night, Log Analytics rows plus Event Hub, AzureDiagnostics and
canonical variants; contoso names and documentation addresses). In the app it is the second demo:
Data tab, *Run the AGW + ARTEX demo*.

### K. ARTEX worker IDs, self-naming and the Workers view

Renzon Cruz described two traces the ARTEX agent framework leaves ("ARTEX workers leave their
ID on your machines", 24 Dec 2026; "ARTEX leaves its name in your logs", 25 Dec 2026), and Wiz
described intent IDs in agentic offensive frameworks ("Inside Agentic Offensive Frameworks:
Intent IDs", 25 Nov 2026). Webprint looks for both with its own code. They are **leads, not
attribution**: the text is written by the client or the operator, it never changes a score,
verdict, tier, campaign or label, and absence is never read as "not ARTEX".

1. **Worker IDs.** Tokens `i` + 2 to 7 digits, bounded by `/ \ _ - space ' " = .` or the string
   ends, from decoded URL paths and decoded query values (before redaction), Defender command
   lines and folders, Entra audit target names, Key Vault object names and AKS object names. Not
   from user agents, parameter names or random ids (GUIDs, long hex, JWTs, base64). Common size
   and CPU names (`i16 i32 i64 i128 i386 i486 i586 i686 i915`) are excluded. From web requests an
   ID counts only on attack-like requests. Full task paths (`tasks/<n>/i<id>`) and loot file names
   (`i<id>_<host>__<path>`, decoded to the host and the path, user folders shown as `<user>`)
   count anywhere.
2. **Score and confidence.** A full task path 3, an ARTEX keyword nearby 2, a decoded loot name
   2, another ID nearby 1, the same ID on more than one host or source 1, a short lifetime 1
   (judged only on runs longer than three days); shown from 2, and only with a point of its own
   (a task path, a keyword, a loot name or a second host): nearby IDs and a short lifetime alone
   are what a scanner crawling a small `/item/i<digits>` catalogue earns, so those IDs are only
   counted. A request logged at two tiers (Application Gateway in front of App Service, Front
   Door in front of Application Gateway) is one request: the back-tier row adds no second source,
   host or count when the front tier's logs are in the run. Every shown ID is a *lead*; a
   *strong lead* needs two of: more than one host within minutes, concurrent IDs, a full task
   path, an ARTEX keyword. IDs that look
   like an application's own namespace (hundreds on one host, or one ID used by five or more
   addresses) are suppressed and counted. A task path in a Defender command line raises the
   confidence but is **not** "AI tooling recorded".
3. **Self-naming tokens.** `artex`, `artx` and `pentest` tokens in decoded field values (not in
   `StartExperiencesApp`; a value whose letters are percent-encoded, once or twice, is decoded
   first), kept as a class (`artex_<word>`, `artex_<word>_N`, `artx_<hex8>`) and the literal,
   never the surrounding value. From a password-like parameter (`password`, `pwd`, `pw`,
   `token`, `key`, ...) only a shape is kept (`artx_<a>_<a>`: no letter of the value), and a
   loot name there is dropped; hashed extras names (`extras_hash_names`) keep the same shape.
   A name hit is a lead; strong only with worker IDs from the same source and address, or the
   same literal in two or more source kinds. `pentest` may be your own team: an address in
   `cisa_authorized` or the IP allow-list moves the hit (and the address's ARTEX cell) to
   *Authorised testing*. Most of an agent's requests carry no name (Cruz reports about 92 % for
   the night he describes), so every hit links to everything else that address did.
4. **Generic odd prefix** (low confidence): the same unusual prefix in two or more source kinds,
   one of them an SQL identifier in a URL.
5. **Where to see them.** The **Workers** tab (IDs with score, confidence and reasons, loot
   names, tokens, authorised testing, generic prefixes; filters by campaign and address;
   *KQL for these workers*, which follows the filter), Investigate `worker:i314` or `name:artex_drop`, the ARTEX column of
   Threat IPs and Campaigns, and the ARTEX marks card of the Overview. `report.artex`,
   `ips.rows[].artex` and `campaigns[].artex` hold the data.
6. **Marks-only sources.** AKS audit (`kube-audit`, `kube-audit-admin`, `AKSAudit`,
   `AKSAuditAdmin`; `kube-audit-admin` is much smaller) and DNS query logs (`DNSQueryLogs`,
   `AZFWDnsQuery`, the Azure Firewall DNS proxy log) are read for marks only: no episode, no
   kill-chain stage. The CLI reads them when given; the Splunk app fetches them only with the
   Settings switch on, because the search would scan their whole volume. SMB share names are not
   readable from any source webprint reads (a gap); the KQL export hunts them.

### L. Traffic features and payload structure

All of it is measured before redaction and kept only as numbers and names.

* **User-agent rotation** per session and address: distinct user agents, the most in 5 minutes,
  switches and requests per agent. *Rotating* needs at least 5 agents, 4 in 5 minutes, frequent
  switches and at most 3 requests per agent, and, where JA4 is logged, at most two TLS
  fingerprints; without that proof it reads "many user agents from one address (rotation by one
  client, or several clients behind NAT)". User agents are client claims.
* **Site-wide rises** in distinct user agents per hour (or day), against the median of the
  previous 24 buckets: "rose", never "new", and "short history" for the first six.
* **Repeated parameter names** (`?tag=a&tag=b`), with or without conflicting values: common in
  multi-select forms and also what HTTP parameter pollution looks like, so it is described, never
  called an attack. Values are compared inside the parser and never stored.
* **Header sets** where API Management logs header names (hash of the names, rare sets), and
  expected browser headers and cookies where the logs carry them (App Service: cookie and
  referer presence; Front Door: referer; Application Gateway: none). "Absent" is claimed only
  for headers that source logged at least once.
* **Payload structure (S)**: entropy and variety of query-value shapes on attack requests. It
  fires on varied, structured payloads (2–5 bits per character) focused on one or two routes,
  with new shapes right after error responses. A payload list swept over many routes (a DAST
  scanner), one template replayed, or random fuzz strings do not count. S can take the place of
  "rephrased after a WAF block" in the reaction pattern, which matters in WAF Detection mode,
  where nothing is blocked. The AI caps are unchanged: behaviour alone gives at most *AI
  assistance suspected (low, behaviour only)*, medium needs an external corroborator, and the
  LLM analyst never sees these features.

Items 1 to 3 of this list change no score, verdict, tier, campaign or label; S affects only the
execution axis.

### M. KQL hunting queries

From a run, webprint writes hunting queries for Microsoft Sentinel / Log Analytics: the
High-fidelity addresses, the Threat IPs with an attack tier of medium or high (their detections
as catalogue ids in a comment), the shown worker IDs and self-naming tokens, and generic worker
and name hunts, for the Application Gateway, Front Door, API Management, App Service, Defender,
Entra audit, Key Vault, AKS, DNS and SMB tables (templates not verified against Microsoft Learn
are titled `[unverified]`).

* **In the app**: Threat IPs → *Export* → *KQL hunting queries (.kql)*, the High-fidelity bar,
  or Workers → *KQL for these workers*. The file is `<run>.webprint.kql`; only the look-back and
  table choice are remembered.
* **From the command line**: `webprint kql --report R --out F` or `webprint detect ... --kql F`
  (options in [Command line](#command-line)). Both give the same bytes as the app.
* **Safe by construction**: every address, ID, token and time is validated again when it is
  written, strings are escaped, and the templates are constants; host names, paths, user agents
  and free text never enter a query. CISA-authorised, allow-listed and authorised-tester
  addresses never enter a list. The queries only read; the analysis stays in Splunk.

### N. Baseline at scale: quotas and sampling

An estate with millions of events a day puts 10-50 million records in a 7-day baseline, far
more than one browser tab can hold (about 1.4 million records when the tab's memory budget is
2 GB). From
0.1.8 the Splunk app plans the baseline inside the tab's memory before anything is fetched,
and fetches it in a way Splunk's limits and slow networks cannot break.

* **Exact when it fits.** A window that fits the Row budget (default 1,000,000 in 0.1.8; from
  0.1.9 what this tab holds when built in slices, up to 6,000,000, section O) is fetched whole,
  and the baseline and every report are byte-identical to 0.1.7 and to the Python engine.
* **Sampled when it does not.** The window is cut into whole UTC time blocks (12 h down to
  15 min) and blocks are picked round-robin over the 14 weekday x half-day periods, so every
  period is represented; blocks are kept at least the idle gap apart, so no session spans two
  blocks, and a session running past a block's edge is cut there. The default Row budget is then
  raised just enough to reach the minimum sample, up to the most this tab holds (the Row
  budget field shows that maximum). Only the chosen blocks' records leave Splunk (a window
  clause built from integers). At 50M records and 2 GB the sample is about 2.2 % (1.1M
  records, 15-minute blocks, all 14 periods) and the worker heap peaks at about 0.93 GB.
* **"Sampled N %" everywhere.** A sampled baseline shows a badge on the Data card, a pill in the
  header on every view (its popover gives the blocks, the exact share and the caveats), a fixed
  banner line, the job summary, the report (`sampling.baseline`), the LLM prompt and KQL header
  line, and the CSV and PNG export names (`.sampled-2.2pct.csv`). Append is not offered on a
  sampled baseline; rebuild the window instead.
* **The minimum.** Below 2 % of the window's events (Settings, *Baseline sample minimum*, 1-100 %;
  100 % turns sampling off) the build is refused before any search, with the reason and the
  choices: the newest whole days that would build, lower the minimum for this page, raise the
  Row budget, or more memory. How well a 1-3 % time-block sample scores against an exact
  baseline has not been measured yet; the popover says so.
* **Your Splunk quota.** The app reads your search disk quota and concurrent-search limit at run
  time from built-in splunkd endpoints (your user context, your roles, your own search jobs).
  When a role cannot be read it uses Splunk's defaults (admin: 10,000 MB and 50 searches;
  otherwise 100 MB and 3 searches). It sizes the slices and the number of searches at a time
  from that, so a build never fills the quota: a 100 MB user runs two searches of about 70,000
  rows each. If other searches hold the quota, it says so ("Your Splunk search disk quota (100
  MB) is used by other searches") without naming them.
* **408, 429 and slow proxies do not abort a build.** Each slice is a normal search job with
  the app's own id: a lost reply finds the job instead of starting a second one, a page that
  stalls for 25 s or is cut resumes at its first missing row, 408/429/502/503/504 are retried
  with a shared, growing back-off that honours Retry-After, the number of searches drops while
  Splunk is busy and rises again after clean slices, a truncated or finalized job is split and
  fetched again (never partially kept), and every job is deleted at the end, also on failure or
  Cancel. The extra sources (Entra, Key Vault, Defender, ...) count against the same budget.
* **Progress.** The job panel shows slice i of n, rows, MB and the time left; Details shows
  the searches, the quota, waits and retries. Progress, toasts and errors carry numbers and
  fixed words only, never an address (Splunk's own messages are scrubbed).
* **The same baseline in Python.** The Data card's *Python* disclosure gives the commands:
  `ir fetch --cells` for each block (the browser's 6 h cells, 0.1.9) and `ir run --baseline-days
  --baseline-window "a,b;..." --baseline-sampled "method=tiles;tile_s=900;..."`, which gives the
  browser's report byte for byte. `--baseline-days` builds the baseline in cells, as the browser
  does (the same state as without it); `--partials DIR` keeps the cells for the next run, which
  reuses them (the files hold entity IP addresses: keep DIR outside any shared folder).

What is measured (mock Splunk and docker Splunk 10.6) is in
[splunk/PERFORMANCE.md](splunk/PERFORMANCE.md) "The Splunk job path" and "The guarded baseline
budget"; the design in [splunk/DESIGN.md](splunk/DESIGN.md) section 30. Section O below is what
0.1.9 adds: compact records, the build in slices, resume and the slice cache. The entity sample
comes in a later version.

### O. Baseline in slices: resume and the slice cache

From 0.1.9 the Splunk app builds a baseline in 6-hour UTC slices, keeps the finished slices in
this browser, and merges them into the same baseline a build in one piece would give, byte for
byte.

* **Exact up to about 5-6 million records.** Between reading and sessionizing, records are kept
  in compact typed arrays (strings interned once), and each slice is joined and sessionized on
  its own; only what may still change (join groups that may meet a later record, sessions that
  may still grow) is carried into the next slice. A tab with the default memory budget now
  builds a window of up to 6,000,000 records exactly (Chromium, measured on the mock Splunk:
  3M records peak at 786 MB of worker heap, 5M at 1.07 GB, the 6M cap at 1.34 GB). A larger
  window is sampled as in section N, to about 3,000,000 records by default, with the badge and
  the 2 % minimum; the Row budget hint on the Data card states both numbers.
* **The same baseline.** The merged baseline equals the build in one piece: the canonical state
  digest and the reports are identical in Node, Chromium and Python, on the demo, the 1M
  fixture, windows whose days differ, a DST change, non-UTC user time zones, missing and partial
  days, and sessions and join groups that cross slice boundaries (splunk/PARITY.md). A join
  reference that spans more slices than the carry holds makes the app build that window in one
  piece instead, and say so; it never guesses.
* **Resume.** A build stopped by a reload, a closed tab, a time-out or a network failure
  resumes from the slices it finished: the Baseline card offers *Resume* ("Resume fetches the
  remaining 7") and only the unfinished slices are fetched again. A finished build whose State is
  not in the tab can be loaded from the stored slices without fetching any data (only the census
  is searched). While another tab builds the same baseline, the card says so and offers no
  Resume.
* **The next day fetches only the new slices.** The default Build window starts at 00:00 UTC
  seven days ago, so the next day's build reuses the stored slices of the days it shares and
  fetches the new ones. Plan says how many slices are stored and how many rows remain to fetch.
  A slice is reused only if its settings, its census (the event counts Splunk reports for it,
  so late-arriving data is noticed) and the state carried into it all match; anything else is
  fetched again, so reuse never changes the result.
* **Where the slices are kept, and for how long.** In the browser's origin-private file system
  (OPFS), per baseline, under the analyst's own storage. They hold the window's entity IP
  addresses, so they expire on their own 48 h after their last use (Settings, *Stored baseline
  slices*: 0-336 h; 0 keeps them only to resume a build, at most a day), and are removed with
  *Delete* on the saved baseline, *Clear cache*, *Clear all stored slices*, *Clear my data*, and
  when the browser's storage runs short (a quota check before every write; past it the rest of
  the build stays in memory). Nothing is written to `localStorage` except the lifetime (a
  number); progress, toasts and the job panel show numbers and fixed words only. Without OPFS (an
  old browser, or Splunk Web over plain HTTP) the build still runs in slices, held in memory,
  with no resume or reuse; the Data card says why.
* **Progress.** The job panel shows "Slice 9 of 12 (6 h, UTC) · 8 from this browser · 1
  fetched" and, in Details, the rows carried between slices and the cache size.
* **The same build in Python.** `ir fetch --cells` and `ir run --baseline-days [--partials DIR]`
  (section N) build in the same slices; `--partials` is the Python counterpart of the browser's
  stored slices.

The measurements (memory, time, stored bytes, resume, next day) are in
[splunk/PERFORMANCE.md](splunk/PERFORMANCE.md) "Baseline in slices (0.1.9)"; the design in
[splunk/DESIGN.md](splunk/DESIGN.md) section 31.

## Quick start

```bash
pip install -e .                    # numpy only; extras: [fast] orjson, [eventhub] the consumer,
                                    #   [geo] MaxMind ASN/city, [claude] the Claude analyst, [dev] pytest
webprint synth --out wp_demo        # demo estate: 10 normal days + 1 live day with 16 planted attacks

webprint baseline wp_demo/baseline.jsonl wp_demo/baseline_extras.jsonl \
    --state wp_demo/state --config wp_demo/config.json
webprint tune --state wp_demo/state --apply     # optional: threshold from the baseline's own distribution
webprint detect wp_demo/live.jsonl wp_demo/live_extras.jsonl --state wp_demo/state \
    --report wp_demo/live.report.json
```

The demo files hold Event Hub message bodies (`{"records": [...]}`), one per line, in the
shapes the four diagnostic categories produce. Redelivered messages are included. The
`*_extras.jsonl` files hold the five optional cloud sources. `config.json` holds the estate's
allow-lists (Front Door backends, the APIM VIP, the fronted sites, the known pentest scanner)
and the device map for the kill chain.

On one core the whole run takes about 20 s:

| Step | Time | Result |
|---|---|---|
| `synth` | 3 s | 102 275 baseline records, 54 397 live records, 10 637 extra-source events |
| `baseline` | 8 s | 4 157 sessions from 86 686 requests, 1 668 profiles |
| `tune` | 3 s | outlier threshold 0.778 |
| `detect` | 5 s | 1 266 sessions, 41 800 requests |

Expected result after `tune --apply`. No ordinary session is flagged *likely malicious*. Shown
here: one line per finding kind, signals trimmed.

```
1266 sessions, 41800 requests: 111 outliers, 7 clusters (397 sessions), 11 pattern and 224 campaign anomalies

[OUTLIER+CLUSTER+PATTERN] 198.51.100.23 [ip:198.51.100.23] @2026-12-14T01:00:00Z nn=0.687618 cluster=C1(4 networks) pattern=vuln_scanner (0.849, high) campaign=K0024(1d/1 nets) risk=10/10 LIKELY_MALICIOUS
  - [pace/3] 207 distinct paths within 300s: machine-speed crawl
  - [structure/3] 404 on 347 distinct paths (87% of 400 requests): forced browsing
  - [structure/3] Sensitive paths probed: actuator, admin, api_docs (+14 more); GET /.git/config answered 2xx
  - [structure/3] Scanner user agent: nuclei
[OUTLIER] 203.0.113.77 [ip:203.0.113.77] @2026-12-14T02:00:00Z nn=0.607692 pattern=injection_probing (0.675, medium) risk=10/10 LIKELY_MALICIOUS
  - [structure/3] 30 requests matched an attack rule and still reached the origin (22 answered 2xx)
  - [structure/3] 8 server errors or failed origin calls (27%); after attack requests (possible exploitation)
[CAMPAIGN] 198.18.11.108 [ip:198.18.11.108] @2026-12-14T03:00:03Z nn=1.0 pattern=vuln_scanner (0.631, medium) campaign=K0007(11d/11 nets) risk=10/10 LIKELY_MALICIOUS
[CLUSTER+CAMPAIGN] 91.200.15.27 [ip:91.200.15.27] @2026-12-14T04:00:00Z nn=0.963986 cluster=C2(4 networks) pattern=credential_stuffing (0.775, high) campaign=K0020(2d/7 nets) risk=10/10 LIKELY_MALICIOUS
  - [pace/3] POST /account/login every 20s (45 times, variation 1%): beacon or web-shell polling
  - [structure/3] 45 login attempts, 98% failed; 1 succeeded
    ...                                     (+39 more IPs and 4 /24s of the same kit)
[OUTLIER+PATTERN] 203.0.113.150 [ip:203.0.113.150] @2026-12-14T09:00:00Z nn=0.557335 pattern=agentic_attack (0.806, high) campaign=K0028(1d/1 nets) risk=10/10 LIKELY_MALICIOUS
  - [novelty/3] 6 routes almost no other client uses: GET /services/orders.asmx, POST /admin/export.aspx, POST /default.aspx (+3 more)
  - [pace/3] 23 distinct paths within 10s: machine-speed crawl
  - [pace/3] POST /uploads/rpt.aspx every 15s (180 times, variation 4%): beacon or web-shell polling
  - [pace/3] 35 authorisation failures (401/403) within 60s; a login then succeeded
[OUTLIER+PATTERN] API key partner-acme (contoso-apim) [key:contoso-apim/partner-acme] @2026-12-14T12:00:54Z nn=0.510718 pattern=api_key_leak (0.866, high) campaign=K0029(1d/1 nets) risk=10/10 LIKELY_MALICIOUS
[OUTLIER+PATTERN] 203.0.113.88 [ip:203.0.113.88] @2026-12-14T14:00:00Z nn=0.421786 pattern=bola_enumeration (1.0, high) campaign=K0030(1d/1 nets) risk=10/10 LIKELY_MALICIOUS
[OUTLIER+PATTERN] 203.0.113.200 [ip:203.0.113.200] @2026-12-14T17:00:00Z nn=0.435589 pattern=web_shell_c2 (0.893, high) campaign=K0033(1d/1 nets) risk=10/10 LIKELY_MALICIOUS
[OUTLIER+CLUSTER+CAMPAIGN] 185.220.100.45 [ip:185.220.100.45] @2026-12-14T18:00:02Z nn=0.493784 cluster=C6(25 networks) pattern=l7_flood (0.75, high) campaign=K0034(1d/25 nets) risk=10/10 LIKELY_MALICIOUS
[OUTLIER] 198.51.100.160 [ip:198.51.100.160] @2026-12-14T21:00:00Z nn=0.575879 pattern=agentic_attack (0.714, medium) campaign=K0037(1d/1 nets) risk=10/10 LIKELY_MALICIOUS
[OUTLIER+PATTERN] 192.0.2.150 [ip:192.0.2.150] @2026-12-14T16:00:00Z nn=0.412258 pattern=origin_bypass (1.0, high) campaign=K0032(1d/1 nets) risk=8/10 LIKELY_MALICIOUS
[OUTLIER+PATTERN] API calls without a client identity (contoso-apim) [origin:apim/contoso-apim] @2026-12-14T15:00:00Z nn=0.565644 pattern=api_key_guessing (0.996, high) campaign=K0031(1d/1 nets) risk=7/10 LIKELY_MALICIOUS
[CLUSTER+CAMPAIGN] Hostile requests from 77.80.0.0/24 [net:77.80.0.0/24] @2026-12-14T10:22:15Z nn=0.828972 cluster=C5(300 networks) pattern=distributed_spray (0.7, medium) campaign=K0027(1d/116 nets) risk=6/10 SUSPICIOUS
    ...                                     (+299 more /24s of the same spray)
[OUTLIER+PATTERN] 198.51.100.99 [ip:198.51.100.99] @2026-12-14T19:00:00Z nn=0.688528 pattern=xff_spoofing (0.981, high) campaign=K0036(1d/1 nets) risk=4/10 SUSPICIOUS
[OUTLIER] 66.249.70.12 [ip:66.249.70.12] @2026-12-14T22:00:00Z nn=0.596114 pattern=search_crawler (0.574, low) risk=3/10 SUSPICIOUS
[OUTLIER] 34.100.0.79 [ip:34.100.0.79] @2026-12-14T20:13:00Z nn=0.500933 pattern=partner_cron (0.541, low) risk=0/10 BENIGN
    ...                                     (+29 more sessions of the new shopping agent)

Suppressed:

[OUTLIER+CLUSTER+PATTERN] 192.0.2.10 [ip:192.0.2.10] @2026-12-14T23:00:00Z nn=0.687618 cluster=C1(4 networks) pattern=vuln_scanner (0.849, high) campaign=K0038(1d/1 nets) risk=2/10 BENIGN

Campaign K0028 kill chain (FULL CHAIN (observed), machine speed, adaptive automation, AI suspected; 75 min end to end; ip:203.0.113.150):
  +  0m00s  credential_attack  40 failed Entra sign-ins from 203.0.113.150 in 2 min [aad_signin, joined by ip]
  +  0m00s  probe              web logs (attempt)
  +  0m00s  recon              web logs (attempt)
  +  0m02s  exploit            web logs (status-inferred)
  + 25m00s  foothold           w3wp.exe → cmd.exe, certutil.exe, net.exe (download, recon, shell) x25 in 3 min on web-iis01 [mde_proc, joined by device]
  + 40m00s  credential_access  60 Key Vault reads of 60 objects on contoso-kv by oid:1111...,app:a1b2... from 203.0.113.150 in 4 min [kv, joined by ip]
                               80 Key Vault reads of 64 objects on contoso-kv by app:6666... from 203.0.113.150 in 3 min [kv, joined by ip]
  +  1h05m  privilege          Add service principal credentials by sp:1111... on sp:7777... [aad_audit, joined by ip]
  +  1h15m  cloud_recon        300 Graph resources read in 5 min by app:6666...,sp:7777... (10 operations) [graph, joined by ip]

Campaign K0037 kill chain (partial chain, machine speed, adaptive automation, AI suspected; 0 min end to end; ip:198.51.100.160):
  +  0m00s  credential_attack  web logs (attempt)
  +  0m00s  probe              web logs (attempt)
  +  0m01s  recon              web logs (attempt)
  +  0m02s  exploit            web logs (status-inferred)
  not seen: foothold, privilege, credential_access, cloud_recon

Emerging behaviour:
  A44 (rare): 44 sessions from 8 networks, label sig:credential_stuffing, ..., top pattern credential_stuffing
  E20261214-1 (new): 300 sessions from 300 networks, label b:404:0, b:4xx:1, ..., top pattern distributed_spray
  E20261214-3 (new): 25 sessions from 25 networks, label b:404:0, b:4xx:7, ..., top pattern l7_flood
  E20261214-5 (new): 30 sessions from 30 networks, label b:404:0, b:4xx:0, ..., top pattern partner_cron
  ...

Vanished behaviour:
  A13: expected 36.6 sessions, observed 0; e.g. key:contoso-apim/partner-umbrella, ip:198.51.100.42

Drift (JSD 0.239688): A28 z=+17.2 (92 vs 17.7), A01 z=-8.2 (50 vs 151.8), ...
```

The planted attacks are (DESIGN.md, section 18.4):

| # | Scenario | What is planted | Result |
|---|---|---|---|
| 1 | `scanner` | nuclei, 400 paths in 10 min, `/.git/config` answered 200 | OUTLIER + CLUSTER, `vuln_scanner` |
| 2 | `sqli_probe_then_bypass` | 30 SQLi requests past a WAF in detection mode, 500 x8, then a 400 KB answer | OUTLIER, `injection_probing` |
| 3 | `credential_stuffing_cluster` | 40 IPs in 4 /24s, one UA and TLS fingerprint, a login every 20 s | CLUSTER, `credential_stuffing` |
| 4 | `low_and_slow_spray` | 300 IPs in 300 /24s, 1 or 2 failed logins each over 6 h | CLUSTER of `net:` sessions, `distributed_spray`, *suspicious* (known partial gap) |
| 5 | `leaked_partner_key` | a partner's APIM key used from 7 hosting networks by `python-requests` | OUTLIER, `api_key_leak` |
| 6 | `bola_enumeration` | a valid mobile session reading 600 sequential order ids | OUTLIER, `bola_enumeration` |
| 7 | `api_key_guessing` | 200 APIM `SubscriptionKeyInvalid` with no caller IP | OUTLIER on the `origin:` session, `api_key_guessing` |
| 8 | `origin_bypass` | `curl` straight to `*.azurewebsites.net`, no Front Door record | OUTLIER, `origin_bypass` |
| 9 | `web_shell` | `POST /uploads/img.aspx?cmd=` every 60 s for 40 min | OUTLIER, `web_shell_c2` |
| 10 | `l7_flood_cluster` | 25 IPs in 25 /24s, cache-busting `/search`, rate-limited to 429 | CLUSTER, `l7_flood` |
| 11 | `xff_spoof` | a different `X-Forwarded-For` on every request | OUTLIER, `xff_spoofing`, *suspicious* |
| 12 | `slow_scanner_campaign` | the baseline's daily slow scanner returns | CAMPAIGN over 11 days and 11 networks |
| 13 | `stuffing_kit_return` | scenario 3 is the kit seen on baseline day 8 | campaign first seen 2026-12-11 |
| 14 | `emerging_shop_agent` | 30 IPs of a new shopping agent on a new API route | an *emerging* archetype, not judged malicious |
| 15 | `artex_full_chain` | simulated ARTEX-like adaptive automation: recon, probing mutated after WAF blocks, failed sign-ins, ViewState exploit, a web shell, then `w3wp.exe → cmd.exe`, 140 Key Vault reads, a new service principal credential and Graph reconnaissance | OUTLIER, `agentic_attack` (high), full kill chain joined by device, IP and identity, 75 min end to end |
| 16 | `artex_web_only` | the recon and probe phases of 15, with no cloud events | OUTLIER, `agentic_attack`, partial kill chain naming the stages not seen |

The benign look-alikes are a marketing spike (400 new clients on a new page), a mobile app
release (new UA version), a new partner integration, Googlebot crawling 2 000 pages, an
authorised pentest from a known scanner address (suppressed), a partner whose cron moved to
`curl`, and a partner whose cron stopped (it appears under *Vanished*). None of them is flagged
*likely malicious*. The baseline also holds the ordinary versions of the attacks: Internet
noise scanners, mistyped logins and partner crons. Of the 317 ordinary live sessions, at most a
few are flagged *suspicious* on any seed, and none *likely malicious*.

The ARTEX run shows what each source adds. Without the extra sources, scenario 15 is still an
`agentic_attack` from its web behaviour alone, but its kill chain stops at the web stages and
lists the five missing sources (`detect wp_demo/live.jsonl ...` without `live_extras.jsonl`).

`detect` exits with status 2 when it finds anomalies, so scripts can act on the result.

## Connecting to Event Hub

1. **Stream the logs.** Add a diagnostic setting with *Stream to an event hub* on each
   resource:

   | Resource | Category | Notes |
   |---|---|---|
   | Front Door (Standard/Premium) or classic | `FrontDoorAccessLog` | the client socket IP, TLS fingerprint, cache status, `trackingReference` |
   | Front Door WAF policy | `FrontDoorWebApplicationFirewallLog` | joined to the access log on `trackingReference` |
   | API Management | `GatewayLogs` | in *APIs > All APIs > Settings > Diagnostic logs > Azure Monitor*, add `X-Azure-Ref` and `X-Forwarded-For` to **headers to log**, and keep the client IP (`CallerIpAddress`). `X-Azure-Ref` gives an exact join to the Front Door request; without it, APIM calls can only be attributed to a key or a user |
   | App Service | `AppServiceHTTPLogs` | behind Front Door it sees only Front Door's egress, so it is profiled per site and joined to the client heuristically; direct hits are origin bypass |
   | Application Gateway | `ApplicationGatewayAccessLog` (Log Analytics: `AGWAccessLogs`) | the client is the TCP peer (behind Front Door or a proxy, that proxy); whole-second timestamps; `JA4Fingerprint` when the SSL policy logs it (section J) |
   | Application Gateway WAF | `ApplicationGatewayFirewallLog` (Log Analytics: `AGWFirewallLogs`) | joined to the access log on `transactionId`; Detection-mode matches are never blocks |

   For the kill chain, also stream any of these (all optional):

   | Source | Category | Stage |
   |---|---|---|
   | Defender XDR streaming API | `AdvancedHunting-DeviceProcessEvents` | foothold: a web server process (`w3wp.exe`, `node`, `java`...) spawning shells |
   | Key Vault | `AuditEvent` | credential access: secret, key and certificate reads |
   | Entra ID | `AuditLogs` | privilege: new app credentials, role assignments, consents |
   | Entra ID | `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs` | credential attack: failed sign-ins from the same IP |
   | Entra ID | `MicrosoftGraphActivityLogs` | cloud reconnaissance |
   | AKS | `kube-audit-admin` (or `kube-audit`; Log Analytics `AKSAuditAdmin`, `AKSAudit`) | marks only: ARTEX worker IDs and names in object names (section K) |
   | DNS | DNS security policy `DNSQueryLogs`, Azure Firewall `AZFWDnsQuery` (or the DNS proxy log) | marks only: names in queried domains |

   Each source usually has its own event hub; run one `consume` per hub into the same folder.
2. **Give webprint its own consumer group** on each event hub, for example `webprint`.
3. **Grant read access.** Give the identity that runs webprint the *Azure Event Hubs Data
   Receiver* role on the event hubs. A managed identity is best; a Listen-only shared access
   policy also works. For durable checkpoints, also give it *Storage Blob Data Contributor* on a
   blob container.
4. **Run the consumer:**

   ```bash
   pip install -e .[eventhub,fast]
   webprint consume --namespace mynamespace.servicebus.windows.net --eventhub afd-logs \
       --consumer-group webprint --out web \
       --checkpoint-account-url https://mystorage.blob.core.windows.net --checkpoint-container webprint
   ```

   Authentication uses `DefaultAzureCredential` (managed identity, workload identity,
   `az login`...); `--connection-string` or `EVENTHUB_CONNECTION_STRING` also work. Records are
   redacted, then appended to hourly files keyed on the record time:
   `web/web-YYYYMMDDTHH-p<partition>.jsonl` for the web categories, and
   `web/x-YYYYMMDDTHH-p<partition>.jsonl` for the extra sources. Each batch is flushed and
   fsynced before it is checkpointed, so a crash can replay a batch but never loses one.
   `--processes N` runs N consumers in the consumer group (if one dies or fails, the others
   are stopped and the command exits with an error); `--gzip-after-hours` and
   `--retention-hours` keep the folder bounded (applied about once a minute while consuming).
5. **Build a baseline** from 2 to 4 weeks of files, then run `detect` on new files on a
   schedule, or run `watch` to consume and detect continuously:

   ```bash
   webprint baseline web/ --state state --afd-backend-file AzureFrontDoor.Backend.txt \
       --apim-vip 10.1.2.3/32 --known-scanner 192.0.2.10/32
   webprint tune --state state --apply
   webprint detect web/web-20261215T*.jsonl web/x-20261215T*.jsonl --state state \
       --report today.report.json --learn
   webprint watch --eventhub afd-logs --namespace mynamespace.servicebus.windows.net \
       --consumer-group webprint --state state --every 300 --report-dir reports
   ```

   Both commands also accept a directory or `.gz` files: JSON Lines, a JSON array or
   `{"records": [...]}`, Azure Monitor's storage archive (`PT1H.json`, one record per line,
   split across workers like `.jsonl`), Log Analytics exports (`TimeGenerated`, `Type`,
   `_ResourceId`, and `AzureDiagnostics` columns with `_s`/`_d` suffixes), with or without a
   UTF-8 byte-order mark. `--learn` adds sessions that weren't flagged to the baseline.
   Sessions end after 30 minutes without requests, so run `detect` over whole hours or days.
   On start, `watch` replays the last `idle_gap + lateness` of the sink files so sessions that
   were open when it stopped are rebuilt (`--no-replay` skips this).

   Trust rules worth knowing: a health-probe user agent (`Edge Health Probe`, `AlwaysOn`,
   `HealthCheck/...`) drops a request only when it comes from Front Door's backend range,
   a `--trusted-proxy` or an internal address; from anywhere else it is an ordinary client.
   APIM's `X-Forwarded-For` is believed only when `CallerIpAddress` is Front Door or a trusted
   proxy; otherwise the caller is the client and the header is `xff_spoof` evidence. A
   good-bot user agent softens `machine_speed_crawl` only when the WAF classed the bot
   `GoodBots` or every address is in `good_bot_cidrs` (Google and Bing crawler ranges by
   default).

## Splunk Cloud app

`splunk/` holds **webprint for Splunk Cloud**, a private app that runs this engine in the
analyst's browser (Microsoft Edge or Chrome). Splunk runs one search, through the app's macros,
that turns each Event Hub record (`mscs:azure:eventhub` from the Splunk Add-on for Microsoft
Cloud Services) into a short row; the browser tab builds the baseline and runs detection,
patterns, campaigns and kill chains, with views for the overview, anomalies, patterns,
campaigns and a graph. It ships no server-side code and passes Splunk AppInspect for the
`cloud` and `private_victoria` tag sets.

The browser engine is a port of this one and gives **byte-identical reports** on the same rows.
At start-up it picks the fastest correct compute path (WebGPU with an exact CPU re-score,
WebAssembly SIMD workers, JavaScript workers, a single worker), and every path gives the same
answer. The docker end-to-end run (Splunk on HTTPS, Chromium with WebGPU on SwiftShader) checks
this on every path against `python -m webprint.ir run` on the same Splunk output.

* Install, macros, permissions, usage, Edge settings and troubleshooting:
  [splunk/README.md](splunk/README.md).
* **Download:** ready-to-install packages are in [releases/](releases/), one
  `webprint-<version>-<commit>.spl` per release with its sha256 (newest version is the latest).
* Design: [splunk/DESIGN.md](splunk/DESIGN.md); parity: [splunk/PARITY.md](splunk/PARITY.md);
  vetting: [splunk/APPINSPECT.md](splunk/APPINSPECT.md).
* **Antivirus hygiene.** The package carries the CISA indicator table only in a reversible text
  encoding (wp-r18-v1; decoded in the browser, the digest and every report unchanged), and
  `npm run avscan` (also inside the build and `npm run gate`) fails on CISA plaintext outside
  the `webprint_cisa_*` macros, on common antivirus triggers (download cradles, webshell bodies,
  EICAR, credential-dumping names) and on embedded base64 binaries other than the pinned WASM
  kernel. Before a release, scan the unpacked .spl with Microsoft Defender on Windows
  (splunk/README.md "Build and package"; APPINSPECT.md "AV / Defender hygiene").
* `python -m webprint.ir` projects raw logs to the app's rows, fetches them from Splunk
  (`ir fetch`), and runs the browser's flow in Python (`ir run`), so a result seen in the
  browser can be reproduced here.
* **Large windows.** One browser tab holds about 750 000 live rows per Analyse (see
  [splunk/README.md](splunk/README.md) "Large windows" and
  [splunk/PERFORMANCE.md](splunk/PERFORMANCE.md) "Sizing guidance"). Above that the app offers a
  shorter window, one IP, consecutive parts, a sampled run or the CLI command for the whole
  window. The CLI gives the same report for each: `ir run --live-window a,b` (one part),
  `--live-window "a1,b1;a2,b2" --live-budget-rows N` (a sampled run, recorded in
  `report.sampling`) and `--no-detail` (the app's "Analyse without per-session detail").
* **Large baselines** (0.1.8): a baseline window larger than the tab holds is sampled as whole
  time blocks within the memory budget, at least 2 % of its events (Settings), and marked
  "Sampled N %" wherever it is used; the slices are sized from your Splunk search quota and
  survive 408/429 answers and slow proxies (section
  [N](#n-baseline-at-scale-quotas-and-sampling)). The CLI rebuilds the same baseline with
  `ir run --baseline-window ... --baseline-sampled ...`.

## Command line

```
webprint synth     [--out sample_data] [--seed 7] [--days 10] [--scale --records N ...]
                   [--scenario estate|agw-artex]            agw-artex: the synthetic Application
                                                            Gateway + ARTEX scenario (section J)
webprint consume   --eventhub NAME (--namespace NS | --connection-string CS) [--out web] ...
webprint watch     (consume options) --state DIR [--every 300] [--report-dir DIR] [--learn]
webprint baseline  LOG... --state DIR [--append]
webprint tune      --state DIR [--outlier-pct 0.5] [--margin 0.02] [--apply]
webprint detect    LOG... --state DIR [--report FILE] [--analyst heuristic|claude] [--learn]
                   [--outlier-threshold X] [--cluster-threshold X] [--min-risk N] [--detail]
                   [--pattern-readonly] [--target-ip IP|CIDR ...] [--kql FILE]
webprint detect    LOG... --config C --target-ip IP|CIDR --no-baseline [--report FILE]
webprint show      LOG... [--state DIR] [--entity E]          print fingerprints
webprint export    LOG... --out FILE.jsonl[.gz] [--entity E]  session aggregates
webprint graph     LOG... --out FILE.cypher [--report FILE]   Neo4j import script
webprint catalogue [--out FILE.md]                            the detection catalogue
webprint patterns  list | show | explain | refit | export     the pattern library, archetypes,
                                                              campaigns and kill chains
webprint bench     [--records N] [--workers 1,2,4,8]          measure the pipeline
webprint rules     compile | check | list [--json] | show ID | vectors [--write] | test FILE...
                                                              the vendored CISA rule (ARTEX)
webprint allowlist check FILE... [--config C] [--window-end T] | export FILE... --to csv|txt|json
                   | apply --report IN --allowlist FILE... --out OUT | diff OLD NEW
                                                              the IP allow-list (section I)
webprint ips       --report FILE [--high-fidelity] [--format table|csv|txt|lookup|json] [--out F]
                   [--threat-ips F] [--allowlisted hide|show] [--allowlist F] [--ip IP --ai-fidelity]
                                                              Threat IPs, High fidelity, AI fidelity
webprint kql       --report FILE [--what hifi,threats,workers,names|all] [--tables web,agw,afd,
                   apim,app,host,identity,kv,aks,dns,smb|all] [--lookback run|7d|14d|30d]
                   [--max-ips 500] [--threat-ips F] [--allowlist F] [--out F]
                                                              KQL hunting queries (Sentinel)
webprint eval-dataset --agw-access PATH [--agw-firewall PATH] [--extra PATH] [--ip IP] [--json]
                                                              local evaluation, aggregates only
```

Commands that read logs also take:

* **execution flags** (`--workers`, `--partitions`, `--chunk-bytes`, `--spill-dir`,
  `--spill-compress`, `--no-orjson`, `--progress`). They change speed and memory, never a
  result. `--workers` defaults to all cores. Measured throughput, scaling, memory and Event Hub
  sizing are in [docs/PERFORMANCE.md](docs/PERFORMANCE.md);
* **configuration flags**: `--config FILE`, `--idle-gap`, `--window`, `--entity ip|ip+ua`,
  `--kinds`, allow-lists (`--allow-cidr`, `--trusted-proxy`, `--afd-backend`, `--apim-vip`,
  `--fronted-site`, `--known-scanner`), `--sensitive-route`, `--login-route`, `--threat-ips`,
  and `--mmdb-asn` / `--mmdb-city` (with the `[geo]` extra);
* **pattern flags**: `--patterns FILE` (extra or overriding patterns), `--pattern-layers`,
  `--agent-ua` (more agent user agents), `--extra-category` (`none` for web only),
  `--killchain-window`, `--device-map FILE` (Defender device name → site) and
  `--site-identity SITE=oid:...|app:...` (the managed identity behind a site);
* **IP allow-list** (`detect`, `watch`): `--allowlist FILE` (repeatable; CSV, text or JSON)
  hides the findings of trusted addresses from verdicts, rankings and the exit code, except
  conflicts (CISA, threat intel, a full kill chain);
* **reaction to failures** (`detect`): `--ai-reaction-mode raise|strict|off` (default `raise`:
  the pattern alone gives *AI assistance suspected* at low on an adaptive session and raises a
  corroborated one from low to medium; `strict`: it only raises a corroborated one, never
  creates one; `off`: measured and shown, no effect) and `--hifi` (embed the High-fidelity selection as `report.hifi`);
* **CISA indicators**: `--no-cisa` turns off matching of the vendored CISA rule 261455 (ARTEX,
  TLP:CLEAR); the config fields `cisa_authorized` (`[{"cidr": ..., "identity": ..., "ua": ...,
  "until": ...}]`, a cidr or identity is required) and `cisa_suppress` (`[{"id":
  "c261455:432", "sources": ["app"]}]`) mark authorized tests and silence known-benign ids.

Other commands and options:

* `webprint kql --report live.report.json --out live.webprint.kql` (or `detect ... --kql F`)
  writes self-contained hunting queries for Microsoft Sentinel / Log Analytics: the
  High-fidelity IPs, the Threat IPs with an attack tier of medium or above (their detections
  as catalogue ids in a comment), the shown ARTEX-style worker IDs and self-naming tokens, and
  generic worker and name hunts, per Azure table (Application Gateway, Front Door, API
  Management, App Service, Defender, Entra audit, Key Vault, AKS audit, DNS, SMB share
  events). Only validated addresses, IDs and tokens enter a query; CISA-authorised,
  allow-listed and authorised-tester addresses never do. The queries only read; the analysis
  stays in Splunk. The worker and name hunts follow Renzon Cruz, "ARTEX workers leave their ID
  on your machines" (24 Dec 2026) and "ARTEX leaves its name in your logs" (25 Dec 2026), and
  Wiz, "Inside Agentic Offensive Frameworks: Intent IDs" (25 Nov 2026); the queries are
  webprint's own.
* `webprint patterns explain --report live.report.json --session ID` shows every pattern's score
  for one session, with the evidence for and against it.
* `webprint patterns show --state state --campaigns` shows the campaigns and their kill chains.
* `--analyst claude` runs the triage on Claude (`pip install -e .[claude]`, then set
  `ANTHROPIC_API_KEY`). This sends fingerprints, which include IPs, hosts, routes and user
  agents, to the API.

* `webprint rules` (or `python -m webprint.rules`, needs `pip install -e .[rules]` for
  `compile` and `check`) manages the vendored CISA rule in `rules/sigma/cisa/261455/`:
  `compile` regenerates the table, the browser copy and `macros.conf`; `check` verifies the
  sha256 and a byte-identical recompile; `list` / `show` print indicators; `test FILE...` prints
  the ids each raw record matches. Reports gain `report.cisa` and CISA fields in Threat IPs
  (DESIGN.md section 26). Redacted sink files written before this version have no stored
  indicator key: re-sink them, or run with `--no-cisa`.

DESIGN.md, section 19, has the full reference.

## Evaluation on AIR-DS-2026-001

The repository's tests and fixtures use synthetic data only. To see the Application Gateway and
ARTEX features on a real recording, the research dataset **AIR-DS-2026-001** by Renzon Cruz (`r3nzsec`) holds one
night of an autonomous AI agent (ARTEX) attacking a fictional fintech built in Azure for the
purpose, including Application Gateway access and firewall logs: Hugging Face
[`r3nzsec/air-ds-2026-001-artex-mizan-chain`](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain),
licence **CC BY-NC 4.0**, gated (accept its terms when you sign in). Obtain it yourself under
those terms: nothing from it is in this repository or the Splunk package, no fixture or value is
derived from it, and no threshold was tuned to it.

```bash
webprint eval-dataset --agw-access AGWAccessLogs.jsonl.gz --agw-firewall AGWFirewallLogs.jsonl.gz \
    [--ip ADDRESS] [--json]
```

It runs `detect` in a temporary directory that it removes afterwards (no state, cache or
baseline is kept; `--out` inside the repository or `~/.webprint` is refused) and prints
aggregates only: rows per category, the join rate, the WAF mode mix, the timestamp resolution,
the top addresses with their signals and catalogue ids, the reaction sub-signals (T, P, F, S)
of one address, and the worker-ID and name counts. `WEBPRINT_AIRDS=DIR WEBPRINT_AIRDS_IP=ADDRESS
pytest -m airds tests/test_airds_eval.py` (DIR holds files named `*AGWAccessLogs*` and
`*AGWFirewallLogs*`) runs the same as generic checks. A result that does not
fire is a finding to report, not a threshold to move.

## Sources

* Renzon Cruz, "ARTEX workers leave their ID on your machines", 24 Dec 2026 (worker IDs, task
  paths, loot names; section K).
* Renzon Cruz, "ARTEX leaves its name in your logs", 25 Dec 2026 (self-naming tokens; section K).
* Wiz, "Inside Agentic Offensive Frameworks: Intent IDs", 25 Nov 2026 (intent IDs; section K).
* Renzon Cruz, AIR-DS-2026-001, Hugging Face `r3nzsec/air-ds-2026-001-artex-mizan-chain`,
  CC BY-NC 4.0 (external evaluation source only; see above).
* CISA, Sigma rule 261455 for the ARTEX framework, TLP:CLEAR (section G).

Webprint's code, regular expressions and queries are its own; nothing is copied from these
sources.

## Tests

```bash
pip install -e .[dev] && pytest -q        # about 90 s, plus the Splunk app's tests below
```

With Node 22 and `npm ci` in `splunk/ui`, the suite also builds and vets the Splunk app
(`tests/test_splunk_app.py`), checks the browser engine against this one stage by stage
(`tests/test_js_parity.py`), and runs the app's Node and Chromium tests
(`tests/test_splunk_e2e.py`; `WEBPRINT_BROWSER_TESTS=0` leaves the browser out,
`WEBPRINT_DOCKER_E2E=1` adds the docker Splunk run). Without Node they are skipped.

The tests parse the web categories (Application Gateway included) and the extra sources, check that `--workers`,
`--partitions` and `--chunk-bytes` never change a report or a state on raw logs
(`tests/test_parallel.py`), and test the Event Hub sink and consumer loop against a fake client.
`tests/test_regressions.py` pins one test to each defect fixed in review.
`tests/test_end_to_end.py` runs the quick start above through the CLI and checks every planted
scenario and every benign look-alike. It also runs the ARTEX web-only case and checks that
ordinary traffic is not flagged. To check another seed:

```bash
webprint synth --out /tmp/s3 --seed 3
# baseline and tune as above, then detect with --detail (the checker reads per-session results):
webprint detect /tmp/s3/live.jsonl /tmp/s3/live_extras.jsonl --state /tmp/s3/state \
    --report /tmp/s3/live.report.json --detail
python tests/test_end_to_end.py /tmp/s3/expected.json /tmp/s3/live.report.json
```

Nothing in the suite talks to Azure.

## Known gaps

The main gaps are below; DESIGN.md, section 21, has the full list.

* **No ASN or geography** in the four categories. Without the `[geo]` extra, a spray from
  residential proxies is reported as one finding per /24 (scenario 4: 300 findings), not a
  handful per provider.
* **Kill chain stage times on the web side** are the time of the first request of each kind.
  A stray request during recon can put `exploit` or `credential_attack` at the start of the
  chain (seconds after recon) rather than where the exploitation really happened.
* **Adaptive-automation campaigns link per target site.** One operator moving to another site starts a new
  campaign.
* **Shared API keys and App Service site sessions** leave per-client signals to the client's
  `ip:` session. A wrong heuristic App Service join puts the evidence on the wrong client.
* **New benign automation is still an outlier.** The 30 shopping-agent sessions are reported as
  OUTLIERs with a risk of 0, and as an emerging archetype, until they are learnt.
* **Bodies, cookies and query values are never kept.** Injection in POST bodies and cookie
  replay show only through WAF match variables and their effects.
* **Reaction to failures is approximated.** Access logs carry no response body, so "tried the
  parameter the 400 named" is a parameter-name change on the same route after a request-shape
  error. Rephrasing is compared on a character-class shape: two different payloads with the
  same shape count as one. An agent that pauses the same after every response, successes
  included, is missed by design: the failure contrast needs pauses after failures that are
  clearly slower than after successes, which keeps scanners with a jittered sleep out.
  The thresholds are floors, not tuned on a baseline.
* **Application Gateway logs whole seconds.** The pause after failures, concurrency and
  sub-second tempo are unavailable on Application Gateway-only sessions ("missing: coarse
  timestamps"), and reaction pairs inside one second are left out, so the reaction pattern can
  fire there only through *followed an error* plus *rephrased* or *varied payload structure*.
* **Application Gateway behind Front Door or a proxy.** The access log has no X-Forwarded-For,
  so without Front Door logs every gateway row is profiled per site (`origin:`) and no attacker
  address exists. A heuristic Front Door to Application Gateway join is not built.
* **Header logging.** Only API Management logs request header names, and only those its
  diagnostic setting lists; App Service logs cookie and referer, Front Door only the referer,
  Application Gateway none. Header-set novelty against a baseline is not implemented ("rare in
  this run" only).
* **SMB share names** are not in any source webprint reads (they are in Windows event 5140 and
  Defender `DeviceEvents`); the KQL export hunts them in Sentinel instead. Container image push
  comments (ACR) are not read either.
* **DNS feeds the generic prefix only through named hits.** A DNS name without an
  `artex`/`artx`/`pentest` token or a worker ID is dropped at parse time, so an odd prefix seen
  only in DNS is missed.
* **Redacted sink files lose the pre-redaction features.** Files written by `consume` / `watch`
  are redacted and carry no repeated-name counts, payload entropy, header sets or marks
  ("missing: pre-redacted"); raw diagnostic files, Log Analytics exports and the Splunk app have
  them.
* **Sampled baselines are time blocks, not entities.** A baseline larger than the tab holds is
  a sample of whole time blocks (at least 2 % by default): sessions longer than a block are cut
  at its edges, and popularity is counted from the sampled blocks only. How far scores from a
  1-3 % sample drift from an exact baseline is not measured yet. (0.1.9: a build interrupted
  midway resumes from its finished slices, section O.)
* **Worker IDs and names are client-written.** A site whose own ids look like `i1234` can still
  show a lead (the namespace and attack-like rules keep most of them out); an agent that does not
  write them is not found, and their absence means nothing.
