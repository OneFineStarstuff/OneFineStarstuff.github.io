#!/usr/bin/env sh
# WP-119 (A1 companion): enforced determinism scan.
# Ignore comment-only references; reject executable Math.random usage in governed sources.
# Set DETERMINISM_SCAN_DIR to a fixture directory when testing the scanner itself.
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SOURCE_DIR=${DETERMINISM_SCAN_DIR:-"$ROOT_DIR/webapp/src"}

if [ ! -d "$SOURCE_DIR" ]; then
  echo "SCAN CONFIG ERROR: source directory not found: $SOURCE_DIR" >&2
  exit 2
fi

HITS=$(
  grep -rn \
    --include='*.ts' \
    --include='*.tsx' \
    --include='*.js' \
    --include='*.jsx' \
    "Math\\.random" "$SOURCE_DIR" |
    grep -vE ':[0-9]+:[[:space:]]*(//|/\\*|\\*)' || true
)

if [ -z "$HITS" ]; then
  echo "DETERMINISTIC: no executable Math.random usage in $SOURCE_DIR"
  exit 0
fi

echo "NODETERMINISM: executable Math.random usage found:"
echo "$HITS"
exit 1
