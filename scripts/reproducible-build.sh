#!/usr/bin/env sh
# A4 (WP-114): same-run build consistency for the supervisory webapp.
# There is no root package. The governed UI is webapp/.
# Acceptance: prints "SAME-RUN-CONSISTENT: <sha256-of-hashlist>" and exits 0; exits 1 otherwise.
# This checks two outputs from one job. It is not a cross-machine reproducible-build attestation.
set -eu
cd "$(dirname "$0")/.."

if [ ! -f webapp/package.json ]; then
  echo "BUILD CONFIG ERROR: webapp/package.json is missing" >&2
  exit 2
fi

if [ -f webapp/package-lock.json ]; then
  npm ci --prefix webapp --no-audit --no-fund
else
  npm install --prefix webapp --no-audit --no-fund
fi
rm -rf webapp/dist-a webapp/dist-b webapp/dist
(cd webapp && npx tsc --noEmit)

build_once() {
  (cd webapp && npx vite build --outDir "$1" --emptyOutDir)
}

build_once dist-a
build_once dist-b

hashlist() {
  find "$1" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | awk '{print $1}' | sha256sum | awk '{print $1}'
}

A=$(hashlist webapp/dist-a)
B=$(hashlist webapp/dist-b)
rm -rf webapp/dist-a webapp/dist-b
if [ "$A" = "$B" ]; then
  echo "SAME-RUN-CONSISTENT: $A"
  exit 0
fi
echo "NON_REPRODUCIBLE: $A vs $B (fix bundler nondeterminism; do not weaken the gate)."
exit 1
