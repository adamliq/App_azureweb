# AppInspect gate

Webprint is a Splunk Cloud app, so every package must pass Splunk AppInspect before it ships.
The gate is `sh ui/tools/appinspect.sh` (or `npm run gate` in `splunk/ui`, which builds, packages
and runs the heuristic `tools/check_package.mjs` first). It runs two passes on
`splunk/dist/webprint-<version>.spl`:

    splunk-appinspect inspect <pkg>.spl --mode precert --included-tags cloud
    splunk-appinspect inspect <pkg>.spl --mode precert --included-tags private_victoria

A pass needs 0 error, 0 failure and 0 future_failure. A warning passes only if its check name is
listed in the "Justified warnings" section below with a reason. Anything else fails the gate.
The JSON reports are written to `splunk/dist/appinspect-cloud.json` and
`splunk/dist/appinspect-victoria.json`.

The script uses `splunk-appinspect` from PATH, else the program named by `WEBPRINT_APPINSPECT`,
else it creates `splunk/.venv-appinspect` and installs `splunk-appinspect==4.4.1` there. The
Python test `tests/test_splunk_app.py` runs the gate when AppInspect is available and skips it
otherwise.

## Latest result

splunk-appinspect 4.4.1, package `webprint-0.1.0.spl` (2026-12-17, the package installed and tested in `docker/RESULTS.md`):

| Tag set          | error | failure | future_failure | warning | success | not_applicable | skipped |
|------------------|------:|--------:|---------------:|--------:|--------:|---------------:|--------:|
| cloud            |     0 |       0 |              0 |       1 |      96 |            150 |       1 |
| private_victoria |     0 |       0 |              0 |       1 |      94 |            148 |       1 |

The skipped check is `check_for_valid_package_id`. It applies only to packages that ship an
`app.manifest`. Webprint does not ship one; `app.conf` carries `[package] id = webprint`.

## Justified warnings

- `check_hostnames_and_ips` (cloud and private_victoria): "PRIVATE IP 169.254.169.254 is found in
  appserver/static/pages/engine.host.mjs". This is the cloud instance-metadata address, and it is
  a *detection signature*, not a host the app talks to. The Python engine's route classifier
  (`webprint/route.py`, ported to `src/engine/route.js`) marks a request whose URL contains it as
  a server-side request forgery attempt (payload kind `ssrf`), because attackers aim SSRF at that
  address to steal managed-identity tokens. The engine must keep the literal to give the same
  answer as Python, and nothing in the app opens a connection to any address (every fetch is
  relative to Splunk Web; `tools/check_package.mjs` enforces it). Splitting the string to hide it
  from the scanner would defeat the check, so it is listed here instead.
  The same warning also names "PRIVATE IP 10.0.0.0 is found in appserver/static/pages/webprint.js".
  That is the first entry of the engine's private and bogon range tables (`src/engine/net.js`,
  the port of the tables in `webprint/config.py` and `webprint/parser.py`: `10.0.0.0/8`, `172.16.0.0/12`, ...), which classify client
  addresses. The UI bundle includes them since the IP search and Investigate view
  (`src/engine/lookup.js`) parse and group addresses in the page. They are data, never a host
  the app connects to.

Reviewed public ranges in the engine bundle that AppInspect does not flag but
`tools/check_package.mjs` would (they are allowed there by `REVIEWED_CONFIG_RANGES` in
`tools/rules.mjs`): `66.249.64.0/19`, `157.55.39.0/24`, `207.46.13.0/24` and `40.77.167.0/24`
(search-engine crawler ranges, `DEFAULT_GOOD_BOT_CIDRS`) and `147.243.0.0/16` (Azure Front Door's
backend range, `DEFAULT_AFD_BACKEND`). They are Python config defaults that classify traffic;
nothing connects to them. Likewise `schemas.microsoft.com` and `schemas.xmlsoap.org` appear only
inside the JWT claim-type URIs that the Entra parser reads as keys.

If another warning appears, list its check name here in backticks with the reason it is safe.
The gate script reads this file.

## What the app avoids, and why it passes

- **No server-side parts.** There is no `web.conf`, `server.conf`, `inputs.conf`, restmap, custom
  REST handler, modular input, script or binary. The only conf files are `app.conf` and
  `macros.conf`.
- **No dynamic code.** The bundles have no `eval`, `new Function`, string timers, `blob:` or `data:`
  scripts, `importScripts` or remote imports. `ui/build.mjs` and `tools/check_package.mjs` both
  enforce this. WebAssembly is compiled only inside `engine.host.mjs`, from bytes embedded in the
  bundle.
- **No external loads.** There are no CDN, font or analytics hosts. All fetches are relative to
  the app's own static directory or go to the Splunk REST API on the same origin.
- **Workers.** Workers are started only as
  `new Worker(\`${base}engine.worker.mjs\`, {type: "module"})` from the app's static directory.
- **Packaging.**
  - The archive is reproducible: sorted entries, owner 0:0, files 644 and directories 755.
  - There are no hidden files, no `local/` directory and no `local.meta`.
  - Tar mtimes come from `SOURCE_DATE_EPOCH`, or the last git commit, or 0.
  - The gzip header is fixed.
- **Permissions.** `metadata/default.meta` makes every macro readable by all roles, writable by
  `admin` and `sc_admin`, and not exported.
- **Demo data.** Demo data uses only the documentation address ranges 192.0.2.0/24,
  198.51.100.0/24 and 203.0.113.0/24. Demo data ships only in the GitHub Pages demo, never in the
  app.
