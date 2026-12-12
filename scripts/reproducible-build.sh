#!/usr/bin/env sh
# A4 (WP-114): reproducible webapp build gate.
# Builds the governed webapp twice from one dependency installation and compares outputs.
# Acceptance: prints "REPRODUCIBLE: <sha256>" and exits 0; exits 1 otherwise.
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
APP_DIR="$REPO_ROOT/webapp"
cd "$APP_DIR"

cleanup() {
  rm -rf dist-a dist-b dist
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cleanup

npm install --no-fund --no-audit
npm run build
mv dist dist-a
npm run build
mv dist dist-b

hashlist() {
  (
    cd "$1"
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
  ) | sha256sum | awk '{print $1}'
}

A=$(hashlist dist-a)
B=$(hashlist dist-b)
if [ "$A" = "$B" ]; then
  echo "REPRODUCIBLE: $A"
  exit 0
fi
echo "NON_REPRODUCIBLE: $A vs $B (fix bundler nondeterminism; do not weaken the gate)." >&2
exit 1
