#!/usr/bin/env sh
# Regression test for scripts/determinism_scan.sh comment handling and executable-code detection.
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/gien-determinism-test.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

mkdir -p "$TMP_DIR/src"
cat > "$TMP_DIR/src/comment.ts" <<'EOF'
// Math.random is forbidden in executable code.
/// Math.random should not trigger this scanner in documentation.
EOF

DETERMINISM_SCAN_DIR="$TMP_DIR/src" sh "$ROOT_DIR/scripts/determinism_scan.sh" >/dev/null

cat > "$TMP_DIR/src/implementation.ts" <<'EOF'
export const nonDeterministicValue = Math.random();
EOF

if DETERMINISM_SCAN_DIR="$TMP_DIR/src" sh "$ROOT_DIR/scripts/determinism_scan.sh" >/dev/null 2>&1; then
  echo "FAIL: scanner did not reject executable Math.random usage" >&2
  exit 1
fi

echo "PASS: scanner ignores comment-only references and rejects executable usage"
