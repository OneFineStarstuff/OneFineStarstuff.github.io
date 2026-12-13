#!/usr/bin/env sh
# Reject executable Math.random usage in governed TypeScript/JavaScript sources.
# Comment-only references are permitted. DETERMINISM_SCAN_DIR is for tests.
set -eu

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
SOURCE_DIR=${DETERMINISM_SCAN_DIR:-"$ROOT_DIR/webapp/src"}

if [ ! -d "$SOURCE_DIR" ]; then
  echo "SCAN CONFIG ERROR: could not inspect source directory: $SOURCE_DIR" >&2
  exit 2
fi

HITS=$(
  grep -rnF \
    --include='*.ts' \
    --include='*.tsx' \
    --include='*.js' \
    --include='*.jsx' \
    'Math.random' "$SOURCE_DIR" |
    awk -F: '$3 !~ /^[[:space:]]*(\/\/|\/\*|\*)/' || true
)

if [ -z "$HITS" ]; then
  echo "DETERMINISTIC: no executable Math.random usage in $SOURCE_DIR"
  exit 0
fi

echo "NODETERMINISM: executable Math.random usage found:"
echo "$HITS"
exit 1
