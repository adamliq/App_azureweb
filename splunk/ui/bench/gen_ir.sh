#!/usr/bin/env bash
# Generate IR files for the engine benchmarks (DESIGN 18.2, splunk/PERFORMANCE.md).
#   bench/gen_ir.sh [RECORDS] [OUT_DIR] [--split]
# Synthesises a scaled estate with the Python CLI, then projects it to IR with
# python -m webprint.ir project. Output is cached under OUT_DIR/<RECORDS>/. Never commit it.
#   default:  ir.wpir.csv and extras.wpir.csv (baseline and live days together)
#   --split:  baseline.wpir.csv[.gz], baseline_extras.wpir.csv[.gz], live.wpir.csv[.gz],
#             live_extras.wpir.csv[.gz] and config.json: the input of bench/engine_bench.mjs,
#             bench/pipeline_bench.cjs and bench/ui_bench.cjs
set -euo pipefail
RECORDS="${1:-1000000}"
OUT="${2:-${TMPDIR:-/tmp}/webprint-bench-ir}/${RECORDS}"
SPLIT="${3:-}"
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
PY="${PYTHON:-python3}"
cd "$ROOT"
if [ ! -d "$OUT/raw" ]; then
  mkdir -p "$OUT"
  "$PY" -m webprint synth --scale --records "$RECORDS" --out "$OUT/raw.tmp"
  mv "$OUT/raw.tmp" "$OUT/raw"
fi
logs() { find "$1" -type f \( -name '*.json' -o -name '*.jsonl' -o -name '*.gz' -o -name '*.log' \) ! -name config.json ! -name expected.json | sort; }
if [ "$SPLIT" = "--split" ]; then
  for p in baseline live; do
    if [ ! -s "$OUT/$p.wpir.csv.gz" ]; then
      mapfile -t LOGS < <(logs "$OUT/raw/$p")
      if [ "${#LOGS[@]}" -eq 0 ]; then echo "gen_ir: synth wrote no $p logs under $OUT/raw" >&2; exit 1; fi
      "$PY" -m webprint.ir project "${LOGS[@]}" --out "$OUT/$p.wpir.csv" --extras-out "$OUT/${p}_extras.wpir.csv"
      gzip -kf -6 "$OUT/$p.wpir.csv" "$OUT/${p}_extras.wpir.csv"
    fi
  done
  cp "$OUT/raw/config.json" "$OUT/config.json"
  echo "IR: $OUT ($(cat "$OUT"/baseline.wpir.csv "$OUT"/live.wpir.csv | wc -l) lines)"
  exit 0
fi
if [ -s "$OUT/ir.wpir.csv" ]; then echo "cached: $OUT"; exit 0; fi
mapfile -t LOGS < <(logs "$OUT/raw")
if [ "${#LOGS[@]}" -eq 0 ]; then echo "gen_ir: synth wrote no log files under $OUT/raw" >&2; exit 1; fi
"$PY" -m webprint.ir project "${LOGS[@]}" --out "$OUT/ir.wpir.csv.tmp" --extras-out "$OUT/extras.wpir.csv"
mv "$OUT/ir.wpir.csv.tmp" "$OUT/ir.wpir.csv"
echo "IR: $OUT/ir.wpir.csv ($(wc -l < "$OUT/ir.wpir.csv") lines)"
