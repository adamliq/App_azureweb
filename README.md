# App_azureweb: webprint

Webprint flags web sessions that may come from attackers: scanners, credential stuffing, leaked
API keys, web shells, floods and autonomous AI attack agents (ARTEX-style). It works from the
**Azure web logs** that diagnostic settings stream to **Azure Event Hubs**: Front Door access
logs, Front Door WAF logs, API Management gateway logs and App Service HTTP logs. It can also
read five optional cloud sources (Defender process events, Key Vault, Entra audit and sign-in
logs, Microsoft Graph activity) to follow an attack past the web tier.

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

* it scores each session against a library of 28 known patterns (`vuln_scanner`,
  `credential_stuffing`, `bola_enumeration`, `web_shell_c2`, `agentic_attack`...);
* it finds new kinds of behaviour (*emerging* archetypes) and behaviour that stopped
  (*vanished* archetypes);
* it links sessions into **campaigns** across days and networks;
* for agentic attacks, it builds a **kill chain**: the web stages are joined to the shell the
  web server spawned, the Key Vault reads, the privilege change and the Graph reconnaissance
  that followed.

The signals follow the behaviour of an AI attack agent:

* rapid, varied requests (hundreds of routes in minutes, sub-second think time);
* retries mutated after each WAF block;
* bursts of failed sign-ins;
* agent and tool user agents (`ARTEX`, `python-httpx`, `curl`, headless Chromium, Nmap);
* a web server process spawning shells;
* fast Key Vault reads after a privilege change;
* high client error rates combined with path exploration.

Each finding then gets a context-aware triage, heuristic by default. Secrets and personal data
(cookies, bodies, subscription keys, query values, password-like WAF match values) are removed
at parse time and never stored. See **[DESIGN.md](DESIGN.md)** for the full design, and
**[docs/CATALOGUE.md](docs/CATALOGUE.md)** for how each detection in the catalogue is covered.

Webprint is built for large estates. Parsing and aggregation run as a parallel
map/shuffle/reduce over byte ranges of the input, with bounded memory and spills to disk.
Results are deterministic and do not depend on `--workers`.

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

Campaign K0028 kill chain (FULL CHAIN, machine speed, agentic; 75 min end to end; ip:203.0.113.150):
  +  0m00s  credential_attack  40 failed Entra sign-ins from 203.0.113.150 in 2 min [aad_signin, joined by ip]
  +  0m00s  probe              web logs
  +  0m00s  recon              web logs
  +  0m02s  exploit            web logs
  + 25m00s  foothold           w3wp.exe → cmd.exe, certutil.exe, net.exe (download, recon, shell) x25 in 3 min on web-iis01 [mde_proc, joined by device]
  + 40m00s  credential_access  60 Key Vault reads of 60 objects on contoso-kv by oid:1111...,app:a1b2... from 203.0.113.150 in 4 min [kv, joined by ip]
                               80 Key Vault reads of 64 objects on contoso-kv by app:6666... from 203.0.113.150 in 3 min [kv, joined by ip]
  +  1h05m  privilege          Add service principal credentials by sp:1111... on sp:7777... [aad_audit, joined by ip]
  +  1h15m  cloud_recon        300 Graph resources read in 5 min by app:6666...,sp:7777... (10 operations) [graph, joined by ip]

Campaign K0037 kill chain (partial chain, machine speed, agentic; 0 min end to end; ip:198.51.100.160):
  +  0m00s  credential_attack  web logs
  +  0m00s  probe              web logs
  +  0m01s  recon              web logs
  +  0m02s  exploit            web logs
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
| 15 | `artex_full_chain` | an AI agent: recon, probing mutated after WAF blocks, failed sign-ins, ViewState exploit, a web shell, then `w3wp.exe → cmd.exe`, 140 Key Vault reads, a new service principal credential and Graph reconnaissance | OUTLIER, `agentic_attack` (high), full kill chain joined by device, IP and identity, 75 min end to end |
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

   For the kill chain, also stream any of these (all optional):

   | Source | Category | Stage |
   |---|---|---|
   | Defender XDR streaming API | `AdvancedHunting-DeviceProcessEvents` | foothold: a web server process (`w3wp.exe`, `node`, `java`...) spawning shells |
   | Key Vault | `AuditEvent` | credential access: secret, key and certificate reads |
   | Entra ID | `AuditLogs` | privilege: new app credentials, role assignments, consents |
   | Entra ID | `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs` | credential attack: failed sign-ins from the same IP |
   | Entra ID | `MicrosoftGraphActivityLogs` | cloud reconnaissance |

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

## Command line

```
webprint synth     [--out sample_data] [--seed 7] [--days 10] [--scale --records N ...]
webprint consume   --eventhub NAME (--namespace NS | --connection-string CS) [--out web] ...
webprint watch     (consume options) --state DIR [--every 300] [--report-dir DIR] [--learn]
webprint baseline  LOG... --state DIR [--append]
webprint tune      --state DIR [--outlier-pct 0.5] [--margin 0.02] [--apply]
webprint detect    LOG... --state DIR [--report FILE] [--analyst heuristic|claude] [--learn]
                   [--outlier-threshold X] [--cluster-threshold X] [--min-risk N] [--detail]
                   [--pattern-readonly]
webprint show      LOG... [--state DIR] [--entity E]          print fingerprints
webprint export    LOG... --out FILE.jsonl[.gz] [--entity E]  session aggregates
webprint graph     LOG... --out FILE.cypher [--report FILE]   Neo4j import script
webprint catalogue [--out FILE.md]                            the detection catalogue
webprint patterns  list | show | explain | refit | export     the pattern library, archetypes,
                                                              campaigns and kill chains
webprint bench     [--records N] [--workers 1,2,4,8]          measure the pipeline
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
  `--site-identity SITE=oid:...|app:...` (the managed identity behind a site).

Other commands and options:

* `webprint patterns explain --report live.report.json --session ID` shows every pattern's score
  for one session, with the evidence for and against it.
* `webprint patterns show --state state --campaigns` shows the campaigns and their kill chains.
* `--analyst claude` runs the triage on Claude (`pip install -e .[claude]`, then set
  `ANTHROPIC_API_KEY`). This sends fingerprints, which include IPs, hosts, routes and user
  agents, to the API.

DESIGN.md, section 19, has the full reference.

## Tests

```bash
pip install -e .[dev] && pytest -q        # about 90 s
```

The tests parse the four categories and the extra sources, check that `--workers`,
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
* **Agentic campaigns link per target site.** One operator moving to another site starts a new
  campaign.
* **Shared API keys and App Service site sessions** leave per-client signals to the client's
  `ip:` session. A wrong heuristic App Service join puts the evidence on the wrong client.
* **New benign automation is still an outlier.** The 30 shopping-agent sessions are reported as
  OUTLIERs with a risk of 0, and as an emerging archetype, until they are learnt.
* **Bodies, cookies and query values are never kept.** Injection in POST bodies and cookie
  replay show only through WAF match variables and their effects.
