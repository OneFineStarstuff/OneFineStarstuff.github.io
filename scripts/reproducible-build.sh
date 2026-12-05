#!/usr/bin/env sh
# Same-run build-output consistency check for both application workspaces.
# This is not a hermetic or cross-machine reproducible-build attestation.
set -eu

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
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
  APP_DIR="$ROOT_DIR/$APP"
  mkdir -p "$FIRST_DIR" "$SECOND_DIR"

  if [ ! -f "$APP_DIR/package.json" ]; then
    echo "BUILD CONFIG ERROR: package.json missing for $APP" >&2
    return 1
  fi

  echo "Installing dependencies and building $APP twice"
  (
    cd "$APP_DIR"
    npm install --no-save --no-package-lock --no-audit --no-fund
    rm -rf dist
    npm run build
    test -d dist
    cp -R dist/. "$FIRST_DIR/"
    rm -rf dist
    npm run build
    test -d dist
    cp -R dist/. "$SECOND_DIR/"
  )

  FIRST_HASH=$(hash_tree "$FIRST_DIR")
  SECOND_HASH=$(hash_tree "$SECOND_DIR")
  if [ "$FIRST_HASH" != "$SECOND_HASH" ]; then
    echo "NON_REPEATABLE WITHIN RUN: $APP" >&2
    echo "first:  $FIRST_HASH" >&2
    echo "second: $SECOND_HASH" >&2
    return 1
  fi
  echo "SAME-RUN CONSISTENCY VERIFIED: $APP ($FIRST_HASH)"
}

build_twice "gien-platform"
build_twice "webapp"
