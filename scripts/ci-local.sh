#!/usr/bin/env bash
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SHA="$(git rev-parse HEAD)"
LOG_DIR="saida/ci-local/$SHA"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/ci.log"
DESLOP="${DESLOP:-$HOME/deslop/target/release/deslop.exe}"
GITLEAKS="${GITLEAKS:-$HOME/tools/gitleaks/gitleaks.exe}"

STATUS="success"
{
  RC=0
  echo "=== FORMAT ==="
  uv run --frozen ruff format --check src tests examples scripts || RC=1
  echo ""
  echo "=== LINT ==="
  uv run --frozen ruff check src tests examples scripts || RC=1
  echo ""
  echo "=== TYPES ==="
  uv run --frozen mypy || RC=1
  echo ""
  echo "=== TESTS ==="
  uv run --frozen pytest -q --cov --cov-fail-under=90 || RC=1
  echo ""
  echo "=== REAL MODEL ==="
  if [ -n "${FEINT_LLM_URL:-}" ] && curl -sf "${FEINT_LLM_URL%/v1}/health" >/dev/null; then
    uv run --frozen pytest -q -m llm || RC=1
  else
    echo "skipped: FEINT_LLM_URL is unset or the server is not healthy"
  fi
  echo ""
  echo "=== NO CODE COMMENTS ==="
  if grep -rnE '^\s*#|\s#\s' --include='*.py' src tests examples scripts | grep -v '#!/usr/bin/env'; then
    echo "comment lines found"
    RC=1
  else
    echo "none"
  fi
  echo ""
  echo "=== PROSE AND IMAGES ==="
  if [ -x "$DESLOP" ]; then
    "$DESLOP" check README.md CONTRIBUTING.md SECURITY.md CHANGELOG.md AUDIT.md NOTICE.md docs || RC=1
  else
    echo "deslop not found at $DESLOP"
    RC=1
  fi
  echo ""
  echo "=== SECRETS ==="
  if [ -x "$GITLEAKS" ]; then
    "$GITLEAKS" git --no-banner --redact . || RC=1
  else
    echo "gitleaks not found at $GITLEAKS"
    RC=1
  fi
  echo ""
  if [ "$RC" -ne 0 ]; then
    echo "=== RESULT: failure ==="
    exit 1
  fi
  echo "=== RESULT: success ==="
  exit 0
} 2>&1 | tee "$LOG_FILE"

if [ "${PIPESTATUS[0]}" -ne 0 ]; then
  STATUS="failure"
fi

if command -v gh >/dev/null 2>&1; then
  gh api "repos/gabrielcampeao/feint/statuses/$SHA" \
    -f "state=$STATUS" \
    -f "context=ci-local" \
    -f "description=Local CI: $STATUS" >/dev/null 2>&1 || true
fi

[ "$STATUS" = "success" ]
