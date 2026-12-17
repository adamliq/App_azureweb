#!/bin/sh
# The Splunk Cloud vetting gate (DESIGN.md 15.4): splunk-appinspect with the cloud and
# private_victoria tag sets on the packaged app. Passes when both report 0 error, 0 failure and
# 0 future_failure, and every warning's check name is justified in splunk/APPINSPECT.md.
#
#   sh tools/appinspect.sh [splunk/dist/webprint-<version>.spl]
#
# splunk-appinspect comes from PATH, else $WEBPRINT_APPINSPECT, else a venv this script creates
# in splunk/.venv-appinspect (pip install splunk-appinspect==4.4.1; never packaged).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
splunk=$(cd "$here/.." && pwd)
dist="$splunk/dist"
spl=${1:-}
if [ -z "$spl" ]; then
  spl=$(ls "$dist"/webprint-*.spl 2>/dev/null | sort | tail -n 1 || true)
fi
[ -n "$spl" ] && [ -f "$spl" ] || { echo "appinspect: no package; run npm run package" >&2; exit 2; }

ai=""
if command -v splunk-appinspect >/dev/null 2>&1; then ai=$(command -v splunk-appinspect)
elif [ -n "${WEBPRINT_APPINSPECT:-}" ] && [ -x "$WEBPRINT_APPINSPECT" ]; then ai=$WEBPRINT_APPINSPECT
elif [ -x "$splunk/.venv-appinspect/bin/splunk-appinspect" ]; then ai="$splunk/.venv-appinspect/bin/splunk-appinspect"
else
  echo "appinspect: installing splunk-appinspect 4.4.1 into $splunk/.venv-appinspect" >&2
  python3 -m venv "$splunk/.venv-appinspect"
  "$splunk/.venv-appinspect/bin/pip" install --quiet "splunk-appinspect==4.4.1"
  ai="$splunk/.venv-appinspect/bin/splunk-appinspect"
fi

status=0
for tags in cloud private_victoria; do
  case $tags in private_victoria) out="$dist/appinspect-victoria.json" ;; *) out="$dist/appinspect-$tags.json" ;; esac
  "$ai" inspect "$spl" --mode precert --included-tags "$tags" --output-file "$out" --data-format json >/dev/null 2>&1 || true
  [ -s "$out" ] || { echo "appinspect: $tags produced no report" >&2; status=1; continue; }
  python3 -I - "$out" "$splunk/APPINSPECT.md" "$tags" <<'PY' || status=1
import json, re, sys
report, notes, tags = sys.argv[1], sys.argv[2], sys.argv[3]
data = json.load(open(report))
summary = data.get("summary", {})
bad = {"error": [], "failure": [], "future_failure": [], "warning": []}
for rep in data.get("reports", []):
    for group in rep.get("groups", []):
        for check in group.get("checks", []):
            r = check.get("result")
            if r in bad:
                msgs = [m.get("message", "") for m in check.get("messages", [])][:3]
                bad[r].append((check.get("name"), msgs))
try:
    justified = set(re.findall(r"`(check_[a-z0-9_]+)`", open(notes).read()))
except OSError:
    justified = set()
unjustified = [n for n, _ in bad["warning"] if n not in justified]
counts = {k: summary.get(k, len(v)) for k, v in bad.items()}
print(f"{tags}: " + ", ".join(f"{k} {summary.get(k, 0)}" for k in ("error", "failure", "future_failure", "warning", "success", "not_applicable", "manual_check", "skipped")))
failed = any(bad[k] for k in ("error", "failure", "future_failure")) or unjustified
for k in ("error", "failure", "future_failure"):
    for n, m in bad[k]:
        print(f"  {k.upper()} {n}: {' | '.join(m)}")
for n, m in bad["warning"]:
    print(f"  WARNING {n} ({'justified in APPINSPECT.md' if n in justified else 'NOT justified in APPINSPECT.md'}): {' | '.join(m)[:300]}")
sys.exit(1 if failed else 0)
PY
done
[ $status -eq 0 ] && echo "appinspect gate: PASS ($spl)" || echo "appinspect gate: FAIL ($spl)"
exit $status
