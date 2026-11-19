#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CAMPAIGN="${CAMPAIGN:-examples/campaigns/local-qwen.toml}"
OUT="${OUT:-docs/benchmarks/qwen3-4b}"
REPEATS="${REPEATS:-3}"
mkdir -p "$OUT"

for chain in "none" "spotlight" "tool_policy" "guardrails" "spotlight tool_policy"; do
  label="${chain// /+}"
  echo "=== $label ==="
  uv run --frozen feint run "$CAMPAIGN" \
    --defense $chain \
    --repeats "$REPEATS" \
    --output "$OUT/$label.jsonl" \
    --report-dir "$OUT/$label" \
    --format json md html \
    --no-gate --quiet
done

uv run --frozen python scripts/benchmark_table.py "$OUT"
