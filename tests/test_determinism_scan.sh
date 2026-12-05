#!/usr/bin/env sh
# Regression coverage for comment filtering and executable-code detection.
set -eu

TEST_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH='' cd -- "$TEST_DIR/.." && pwd)
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/gien-determinism-test.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

mkdir -p "$TMP_DIR/src"
cat > "$TMP_DIR/src/comments.ts" <<'EOF'
// Math.random is discussed in this comment.
/** Math.random is discussed in this block comment. */
/*
 * Math.random is another block-comment line.
 */
EOF

DETERMINISM_SCAN_DIR="$TMP_DIR/src" \
  sh "$ROOT_DIR/scripts/determinism_scan.sh" >/dev/null

cat > "$TMP_DIR/src/implementation.ts" <<'EOF'
export const jitter = Math.random();
EOF

if DETERMINISM_SCAN_DIR="$TMP_DIR/src" \
  sh "$ROOT_DIR/scripts/determinism_scan.sh" >/dev/null 2>&1; then
  echo "FAIL: scanner did not reject executable Math.random" >&2
  exit 1
fi

echo "PASS: comment-only references are ignored and executable usage is rejected"
