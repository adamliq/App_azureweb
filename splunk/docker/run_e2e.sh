#!/usr/bin/env bash
# The webprint Splunk app end to end on Splunk Enterprise over HTTPS (splunk/DESIGN.md 17).
#
#   splunk/docker/run_e2e.sh            # reuse the wp-https container, or create one
#   RECREATE=1 splunk/docker/run_e2e.sh # recreate the container (publishes 8088 for HEC)
#   KEEP=1 ...                          # keep the work directory (data, IR, reports)
#   SKIP_LOAD=1 ...                     # the estate is already indexed
#   SKIP_BROWSER=1 ...                  # steps 1-5 only
#   SKIP_BUILD=1 ...                    # install the existing splunk/dist package as it is
#   RUNGS=gpu,js ...                    # the rungs step 6 drives (default: all, then auto)
#   TARGET=203.0.113.150 ...            # the targeted run of steps 5a and 6 (none skips it)
#   CTX=0 ...                           # skip the Splunk context steps 4e, 5c, 5d and 6b
#   CTX_BIG=0 ...                       # skip the >= 1M-row ip_intel pre-pass measurement (5d)
#
# Steps: 1 container, 2 data (synth seed 7 through HEC in the three Event Hub shapes), 3 app
# (installed from splunk/dist/webprint-*.spl when D's package exists), 4-5 SPL fidelity and the
# Python engine on the SPL output (test_e2e.py, with the CISA indicator slot f29 row for row and
# the search time with and without the CISA macros), 4c the CISA vectors through the SPL
# projection (cisa_e2e.py, makeresults: nothing indexed), 4d the CISA extra fixture through the
# file path, Python = JS (cisa_fixture.py), 4e the Splunk context seed (ctx_e2e.py seed: the ES
# stub app webprint_es_stub/, roles wp_plain and wp_time), 5a the targeted reference (ir fetch/run
# --target-ip), 5b the JS ingest layer (ingest_e2e.mjs), 5e the 0.1.8 job path and role quotas
# (jobs_e2e.mjs; creates the role and user wp_q1), 5g the 0.1.9 sliced baseline build
# (sliced_e2e.mjs), 5c the ContextFetcher runs
# (ctx_e2e.mjs), 5d the context gates and parity (ctx_e2e.py check), 6 the page in Chromium
# (page_e2e.cjs), 6b Splunk context in the page (ctx_page_e2e.cjs, ctx_e2e.py page), 7 the
# AppInspect gate (D's tools/appinspect.sh), 8 RESULTS.md. Exit 1 on any failed check.
# Needs docker, python3 (with webprint importable) and, for step 6, node with playwright.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
NAME=${NAME:-wp-https}
IMAGE=${IMAGE:-splunk/splunk:latest}
export SPLUNK_PASSWORD=${SPLUNK_PASSWORD:-Webprint-test-1}
API=https://localhost:8089
WEB=https://localhost:8000
WORK=${WORK:-$(mktemp -d /tmp/webprint-e2e.XXXXXX)}
SEED=${SEED:-7}
mkdir -p "$WORK"
rest() { curl -sk -u "admin:$SPLUNK_PASSWORD" "$@"; }
up() { rest -o /dev/null -w '%{http_code}' "$API/services/server/info" 2>/dev/null | grep -q 200; }
log() { echo "[e2e] $*"; }
status=0

# 1. container ---------------------------------------------------------------------------
if [ -n "${RECREATE:-}" ] && docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  docker rm -f "$NAME" >/dev/null
fi
if ! docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
  if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
    docker start "$NAME" >/dev/null
  else
    log "creating $NAME from $IMAGE"
    docker run -d --name "$NAME" -p 8000:8000 -p 8088:8088 -p 8089:8089 \
      -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
      -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_HTTP_ENABLESSL=true \
      -e SPLUNK_PASSWORD "$IMAGE" >/dev/null
  fi
fi
log "waiting for splunkd"
for _ in $(seq 1 120); do up && break; sleep 5; done
up || { docker logs --tail 30 "$NAME"; exit 1; }
curl -sk -o /dev/null -w '%{http_code}' "$WEB/en-US/account/login" | grep -q 200 \
  || { log "Splunk Web is not answering on $WEB"; exit 1; }

# the test-only index and sourcetype settings (restart once when newly installed)
if ! rest "$API/services/apps/local/webprint_test" -o /dev/null -w '%{http_code}' | grep -q 200; then
  log "installing webprint_test (index azure, sourcetype settings) and restarting"
  docker cp splunk/docker/webprint_test "$NAME:/opt/splunk/etc/apps/webprint_test"
  docker exec -u root "$NAME" chown -R splunk:splunk /opt/splunk/etc/apps/webprint_test
  rest -X POST "$API/services/server/control/restart" -o /dev/null || true
  sleep 20
  for _ in $(seq 1 120); do up && break; sleep 5; done
fi

# HEC token (created once; HEC through docker exec unless 8088 is published)
TOKEN=$(rest "$API/servicesNS/nobody/splunk_httpinput/data/inputs/http/http%3A%2F%2Fwebprint_e2e?output_mode=json" \
  | python3 -c 'import json,sys
try: print(json.load(sys.stdin)["entry"][0]["content"]["token"])
except Exception: print("")')
if [ -z "$TOKEN" ]; then
  rest -X POST "$API/servicesNS/nobody/splunk_httpinput/data/inputs/http" -d name=webprint_e2e \
    -d index=azure -d indexes=azure -d sourcetype=mscs:azure:eventhub -o /dev/null
  rest -X POST "$API/servicesNS/nobody/splunk_httpinput/data/inputs/http/http/enable" -o /dev/null || true
  TOKEN=$(rest "$API/servicesNS/nobody/splunk_httpinput/data/inputs/http/http%3A%2F%2Fwebprint_e2e?output_mode=json" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["entry"][0]["content"]["token"])')
fi
VIA=()
if ! docker port "$NAME" 8088 >/dev/null 2>&1; then VIA=(--via-docker "$NAME"); fi

# 2. data ------------------------------------------------------------------------------
python3 -m webprint synth --out "$WORK/synth" --seed "$SEED" >/dev/null
INDEXED=$(rest "$API/services/search/v2/jobs/export" -d output_mode=csv -d earliest_time=0 \
  --data-urlencode 'search=| tstats count where index=azure source="webprint:e2e*"' | tail -1 | tr -d '"\r')
if [ -z "${SKIP_LOAD:-}" ] && [ "${INDEXED:-0}" = "0" ]; then
  log "loading the estate through HEC"
  python3 splunk/docker/load.py --token "$TOKEN" "${VIA[@]}" --big \
    "$WORK/synth/baseline.jsonl" "$WORK/synth/baseline_extras.jsonl" \
    "$WORK/synth/live.jsonl" "$WORK/synth/live_extras.jsonl" | tee "$WORK/load.json"
  sleep 30
else
  log "estate already indexed ($INDEXED events)"
fi

# 3. app -------------------------------------------------------------------------------
if [ -z "${SKIP_BUILD:-}" ] && command -v node >/dev/null && [ -d splunk/ui/node_modules ]; then
  log "building and packaging the app"
  (cd splunk/ui && npm run --silent package) >/dev/null
fi
PKG=$(ls -t splunk/dist/webprint-*.spl 2>/dev/null | head -1 || true)
if [ -n "$PKG" ]; then
  log "installing $PKG"
  docker cp "$PKG" "$NAME:/tmp/webprint.spl"
  docker exec -u root "$NAME" chmod 644 /tmp/webprint.spl
  rest "$API/services/apps/local" -d name=/tmp/webprint.spl -d filename=true -d update=true \
    -o /dev/null -w "app install: HTTP %{http_code}\n"
  # (page_e2e.cjs bumps Splunk Web's static cache: a reinstall of the same version would
  # otherwise keep serving the old bundles)
else
  log "no splunk/dist/webprint-*.spl yet: the SPL runs inline (generated macros)"
fi

# 4-5. SPL fidelity, Python on the SPL output ----------------------------------------------
# Always with the generated macros inlined: `webprint.ir fetch` searches through /services/
# (the search app's namespace), where the app's macros are not visible because default.meta
# exports nothing system-wide. The installed macros are exercised by steps 5b and 6, which
# search in the webprint namespace as the page does.
python3 splunk/docker/test_e2e.py --work "$WORK" --synth "$WORK/synth" --inline-macros \
  --results splunk/docker/RESULTS.md || status=1

# 4c-4d. CISA ARTEX: the frozen vectors through the SPL projection (makeresults, nothing indexed),
# the extra fixture through the file path (Python = JS; the page opens the report in step 6)
python3 splunk/docker/cisa_e2e.py --results splunk/docker/RESULTS.md || status=1
python3 splunk/docker/cisa_fixture.py --work "$WORK" --baseline "$WORK"/ir/baseline/*.wpir.csv* \
  --config "$WORK/synth/config.json" --results splunk/docker/RESULTS.md || status=1

# 4e. Splunk context (DESIGN.md 28): the ES stub app, roles wp_plain / wp_time, the seed -----
CTX=${CTX:-1}
if [ "$CTX" != 0 ]; then
  python3 splunk/docker/ctx_e2e.py seed --work "$WORK" || status=1
fi

# 5a. the targeted reference (splunk/DESIGN.md 22.9): only TARGET's web rows from Splunk, then
# baseline -> tune --apply -> targeted detect over the live day; step 6 compares the page with it
TARGET=${TARGET:-203.0.113.150}
if [ "$TARGET" != none ]; then
  rm -rf "$WORK/ir/target"
  python3 -m webprint.ir fetch --url "$API" --earliest 2026-12-14T00:00:00Z --latest 2026-12-15T00:00:00Z \
    --out "$WORK/ir/target" --insecure --inline-macros --target-ip "$TARGET" >/dev/null || status=1
  python3 -m webprint.ir run --config "$WORK/synth/config.json" --baseline "$WORK"/ir/baseline/*.wpir.csv \
    --live "$WORK"/ir/target/*.wpir.csv --live-window 1797206400,1797292800 --target-ip "$TARGET" \
    --canonical --report "$WORK/report_target_py.json" || status=1
fi
export TARGET

# 5b. the browser's ingest layer (Node) on the same Splunk: export and job paths --------------
INGEST_ARGS=()
[ -n "$PKG" ] || INGEST_ARGS=(--inline-macros)
RESULTS=splunk/docker/RESULTS.md node splunk/docker/ingest_e2e.mjs --work "$WORK" "${INGEST_ARGS[@]}" | tee "$WORK/ingest.log" || status=1

# 5e. the 0.1.8 job path and role quotas: job path = export path, a 700k-row job with max_count,
# a forced finalize (recorded), DELETE frees disk, admin / wp_plain / wp_q1 quotas ------------
node splunk/docker/jobs_e2e.mjs "${INGEST_ARGS[@]}" --out "$WORK/jobs_e2e.json" --results splunk/docker/RESULTS.md | tee "$WORK/jobs.log" || status=1
node splunk/docker/budget_e2e.mjs "${INGEST_ARGS[@]}" --out "$WORK/budget_e2e.json" --results splunk/docker/RESULTS.md | tee "$WORK/budget.log" || status=1
# 5g. 0.1.9 the sliced baseline build: the cell plan keeps 0.1.8's edge-pad set, the sliced
# engine build = the one-shot (state digest)
node splunk/docker/sliced_e2e.mjs "${INGEST_ARGS[@]}" --out "$WORK/sliced_e2e.json" | tee "$WORK/sliced.log" || status=1

# 5c-5d. Splunk context: the browser's ContextFetcher (Node) against the stub, then the 14.3
# gates over SPL, the seed's ground truth and Python = JS on the fetched input
if [ "$CTX" != 0 ]; then
  node splunk/docker/ctx_e2e.mjs --work "$WORK" | tee "$WORK/ctx_node.log" || status=1
  python3 splunk/docker/ctx_e2e.py check --work "$WORK" --results splunk/docker/RESULTS.md \
    $( [ "${CTX_BIG:-1}" = 0 ] && echo --no-big ) || status=1
fi

# 6. the page in Chromium ----------------------------------------------------------------
if [ -z "${SKIP_BROWSER:-}" ] && [ -n "$PKG" ] && [ -f splunk/docker/page_e2e.cjs ] && (cd splunk/ui && node -e 'require("playwright")') 2>/dev/null; then
  REPORT_PY="$WORK/report_spl_py.json" CONFIG="$WORK/synth/config.json" OUT="$WORK/page" \
    FIXTURE_REPORT="$WORK/fixture/report_fixture_py.json" \
    SHOTS=splunk/app RESULTS=splunk/docker/RESULTS.md node splunk/docker/page_e2e.cjs \
    | tee "$WORK/page.log" || status=1
  # 6b. Splunk context in the page: feed mode live in Splunk Web, screenshots 22-27, and
  # Python ir.run on the page's own context input = the page's canonical report
  if [ "$CTX" != 0 ]; then
    WORK="$WORK" CONFIG="$WORK/synth/config.json" SHOTS=splunk/app node splunk/docker/ctx_page_e2e.cjs \
      | tee "$WORK/ctx_page.log" || status=1
    python3 splunk/docker/ctx_e2e.py page --work "$WORK" --results splunk/docker/RESULTS.md || status=1
  fi
else
  log "browser step skipped (no package, no page_e2e.cjs or no playwright)"
fi

# 7. AppInspect gate (D's script) ---------------------------------------------------------
if [ -n "$PKG" ] && [ -f splunk/ui/tools/appinspect.sh ]; then
  if sh splunk/ui/tools/appinspect.sh "$PKG" > "$WORK/appinspect.log" 2>&1; then gate=PASS; else gate=FAIL; status=1; fi
  cat "$WORK/appinspect.log"
  { printf '\n## Step 7: AppInspect gate (%s, `%s`)\n\n```\n' "$gate" "$(basename "$PKG")"
    grep -E '^(cloud|private_victoria):|WARNING|ERROR|FAILURE' "$WORK/appinspect.log" || true
    printf '```\n'; } >> splunk/docker/RESULTS.md
fi

log "work directory: $WORK"
[ -n "${KEEP:-}" ] || [ "$status" != 0 ] || rm -rf "$WORK"
exit "$status"
