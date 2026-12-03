#!/usr/bin/env sh
# A4 (WP-114): compare two clean builds of the configured web application.
# Default app directory is webapp; set BUILD_DIR to test a different app.
# Acceptance: prints "REPRODUCIBLE: <sha256>" and exits 0, or exits 1 on mismatch.
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=${BUILD_DIR:-webapp}

case "$BUILD_DIR" in
  /*) APP_DIR=$BUILD_DIR ;;
  *) APP_DIR="$ROOT_DIR/$BUILD_DIR" ;;
esac

if [ ! -f "$APP_DIR/package.json" ]; then
  echo "BUILD CONFIG ERROR: no package.json found in $APP_DIR" >&2
  exit 2
fi
if [ ! -d "$APP_DIR/node_modules" ]; then
  echo "BUILD CONFIG ERROR: dependencies are not installed in $APP_DIR" >&2
  exit 2
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/gien-repro.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

hashlist() {
  (cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) |
    sha256sum |
    awk '{print $1}'
}

build_once() {
  (cd "$APP_DIR" && npm run build)
  if [ ! -d "$APP_DIR/dist" ]; then
    echo "BUILD ERROR: expected $APP_DIR/dist after npm run build" >&2
    exit 1
  fi
}

rm -rf "$APP_DIR/dist"
build_once
cp -R "$APP_DIR/dist" "$TMP_DIR/dist-a"

rm -rf "$APP_DIR/dist"
build_once
cp -R "$APP_DIR/dist" "$TMP_DIR/dist-b"

HASH_A=$(hashlist "$TMP_DIR/dist-a")
HASH_B=$(hashlist "$TMP_DIR/dist-b")

if [ "$HASH_A" = "$HASH_B" ]; then
  echo "REPRODUCIBLE: $HASH_A"
  exit 0
fi

echo "NON_REPRODUCIBLE: $HASH_A vs $HASH_B (fix build nondeterminism; do not weaken the gate)." >&2
exit 1
