#!/usr/bin/env sh
# A4 (WP-114): compare paths and bytes from two clean webapp builds in one environment.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/gien-build.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

npm --prefix webapp run build -- --outDir "$tmp/a"
npm --prefix webapp run build -- --outDir "$tmp/b"

hashlist() {
  (cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
}

A=$(hashlist "$tmp/a")
B=$(hashlist "$tmp/b")
if [ "$A" = "$B" ]; then
  echo "REPRODUCIBLE: $A (same environment and dependencies)"
  exit 0
fi
echo "NON_REPRODUCIBLE: $A vs $B (fix bundler nondeterminism; do not weaken the gate)."
exit 1
