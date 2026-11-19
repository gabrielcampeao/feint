#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAILWIND="${TAILWIND:-$HOME/tools/tailwind/tailwindcss-4.3.5.exe}"

if [ ! -x "$TAILWIND" ]; then
  echo "tailwindcss 4.3.5 standalone CLI not found at $TAILWIND (set TAILWIND)" >&2
  exit 1
fi

"$TAILWIND" --input "$ROOT_DIR/styles/report.css" --output "$ROOT_DIR/src/feint/assets/report.css" --minify

sed -i -E '1s#^/\*![^*]*\*/##' "$ROOT_DIR/src/feint/assets/report.css"
sed -i -e "s#:-moz-ui-invalid{box-shadow:none}##" -e "s#Roboto, ##g" -e "s#Arial, ##g" "$ROOT_DIR/src/feint/assets/report.css"
