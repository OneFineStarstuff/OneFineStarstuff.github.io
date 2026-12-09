#!/usr/bin/env sh
# WP-119 (A1 companion): enforced determinism scan; complements lint/eslint.gien.cjs (A1).
# The scan ignores whole-line comments but still fails on executable Math.random usage.
# Usage: scripts/determinism_scan.sh [source-root]
set -eu
cd "$(dirname "$0")/.."

SOURCE_ROOT="\${1:-webapp/src}"
if [ ! -d "$SOURCE_ROOT" ]; then
  echo "NODETERMINISM: source directory not found: $SOURCE_ROOT" >&2
  exit 2
fi

HITS=$(
  grep -rn "Math\.random" "$SOURCE_ROOT" \
    --include="*.ts" --include="*.tsx" --include="*.js" --include="*.jsx" \
    | grep -vE ':[0-9]+:[[:space:]]*(//|/\*|\*|#)' || true
)
if [ -z "$HITS" ]; then
  echo "DETERMINISTIC: no executable Math.random usage in $SOURCE_ROOT"
  exit 0
fi
echo "NODETERMINISM: executable Math.random usage found in $SOURCE_ROOT:"
echo "$HITS"
exit 1
