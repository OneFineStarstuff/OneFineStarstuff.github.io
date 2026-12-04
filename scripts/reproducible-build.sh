#!/usr/bin/env sh
# A4 (WP-140): same-run build-output consistency for the two actual app workspaces.
# This is not a hermetic, cross-machine reproducible-build attestation.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/gien-build-consistency.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

hash_tree() {
  (
    cd "$1"
    find . -type f -print0 |
      LC_ALL=C sort -z |
      xargs -0 sha256sum |
      sha256sum |
      awk '{ print $1 }'
  )
}

build_twice() {
  APP="$1"
  APP_LABEL=$(printf '%s' "$APP" | tr '/' '-')
  FIRST_DIR="$TMP_DIR/$APP_LABEL/first"
  SECOND_DIR="$TMP_DIR/$APP_LABEL/second"
  mkdir -p "$FIRST_DIR" "$SECOND_DIR"

  echo "Building $APP (dependency install occurs once, then two clean builds)"
  (
    cd "$ROOT/$APP"
    test -f package.json
    npm install --no-save --no-package-lock --no-audit --no-fund
    rm -rf dist
    npm run build
    cp -R dist/. "$FIRST_DIR/"
    rm -rf dist
    npm run build
    cp -R dist/. "$SECOND_DIR/"
  )

  FIRST_HASH=$(hash_tree "$FIRST_DIR")
  SECOND_HASH=$(hash_tree "$SECOND_DIR")
  if [ "$FIRST_HASH" != "$SECOND_HASH" ]; then
    echo "NON_REPEATABLE: $APP"
    echo "first:  $FIRST_HASH"
    echo "second: $SECOND_HASH"
    return 1
  fi
  echo "REPEATABLE WITHIN RUN: $APP ($FIRST_HASH)"
}

build_twice "gien-platform"
build_twice "webapp"
echo "SAME-RUN BUILD OUTPUT CONSISTENCY VERIFIED"
