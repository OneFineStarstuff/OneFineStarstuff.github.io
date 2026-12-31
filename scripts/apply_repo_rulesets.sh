#!/usr/bin/env bash
set -euo pipefail

# Updates the "#First Ruleset" branch ruleset across OneFineStarstuff repositories:
# - enforcement: active
# - ref_name: ~DEFAULT_BRANCH only
# - drops required_deployments
# - required_approving_review_count: 0
#
# Dry-run by default. Pass --apply to send PUT requests.
# Authentication comes from GH_TOKEN (or an existing `gh auth login` session);
# the token needs repository administration write access on each repo.

APPLY=0
OUT_DIR="${TMPDIR:-/tmp}/rs-update"
REPO_FILE=""

usage() {
  cat <<'USAGE'
Usage: scripts/apply_repo_rulesets.sh [--apply] [--out-dir <dir>] [--repo-file <file>] [-h|--help]

  --apply           Send PUT requests (default is a read-only dry run)
  --out-dir <dir>   Where to write generated payload JSON files (default: $TMPDIR/rs-update)
  --repo-file <f>   Read "owner/repo ruleset_id" lines from <f> instead of the built-in list
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --apply) APPLY=1; shift ;;
    --out-dir) OUT_DIR="${2:?missing value for --out-dir}"; shift 2 ;;
    --repo-file) REPO_FILE="${2:?missing value for --repo-file}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v gh >/dev/null 2>&1 || { echo "gh CLI is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Not authenticated with gh. Run 'gh auth login' or set GH_TOKEN." >&2; exit 1; }

mkdir -p "$OUT_DIR"

REPOS="$(cat <<'EOF'
OneFineStarstuff/OneFineStarstuff 2949049
OneFineStarstuff/OneFineStardust 2974792
OneFineStarstuff/Onefinebot 2994263
OneFineStarstuff/TheOneEverAfter 2994167
OneFineStarstuff/San-AI 2993810
OneFineStarstuff/OneFineStarstuff.github.io 3073436
OneFineStarstuff/Cosmic-Brilliance 3087845
OneFineStarstuff/State-of-the-Art 6444751
OneFineStarstuff/Pinn 17416877
OneFineStarstuff/21st 17493661
OneFineStarstuff/Jules-AI 17358212
OneFineStarstuff/mm-AI 17419290
OneFineStarstuff/Hesaitun 17492404
OneFineStarstuff/Pinnster 17491622
EOF
)"
if [[ -n "$REPO_FILE" ]]; then
  REPOS="$(cat "$REPO_FILE")"
fi

build_payload() {
  # GitHub rejects null values inside rule parameters (seen on code_coverage),
  # and rejects rulesets carrying hundreds of Integration bypass actors.
  jq '{
    name: .name,
    target: .target,
    enforcement: "active",
    conditions: (.conditions + {ref_name: {include: ["~DEFAULT_BRANCH"], exclude: []}}),
    rules: [
      .rules[]
      | select(.type != "required_deployments")
      | if .type == "pull_request" then .parameters.required_approving_review_count = 0 else . end
      | if has("parameters") then .parameters |= with_entries(select(.value != null)) else . end
    ],
    bypass_actors: (
      (.bypass_actors // []) as $all
      | (if ($all | length) > 10
         then [$all[] | select(.actor_type != "Integration")]
         else $all
         end)
      | map({actor_id, actor_type, bypass_mode})
    )
  }'
}

summarize() {
  jq -r '
    "  enforcement=\(.enforcement) ref_name.include=\(.conditions.ref_name.include | join(","))",
    "  rules: " + ([.rules[]
      | if .type == "pull_request" then "\(.type)[approvals=\(.parameters.required_approving_review_count)]" else .type end
    ] | join("; "))
  '
}

ok=0
failed=0
skipped=0

while read -r repo id; do
  [[ -z "${repo:-}" || "$repo" == \#* ]] && continue
  slug="${repo//\//_}"
  current="$OUT_DIR/${slug}-${id}.current.json"
  payload="$OUT_DIR/${slug}-${id}.payload.json"

  echo "=============================================================="
  echo "$repo / ruleset $id"

  if ! gh api "repos/$repo/rulesets/$id" >"$current" 2>"$OUT_DIR/${slug}-${id}.err"; then
    echo "  SKIPPED (GET failed): $(head -c 300 "$OUT_DIR/${slug}-${id}.err")"
    skipped=$((skipped + 1))
    continue
  fi

  echo "CURRENT:"
  summarize <"$current"

  if ! build_payload <"$current" >"$payload" || [[ ! -s "$payload" ]]; then
    echo "  SKIPPED (failed to build payload)"
    skipped=$((skipped + 1))
    continue
  fi

  echo "TARGET:"
  summarize <"$payload"

  if [[ "$APPLY" -ne 1 ]]; then
    echo "  DRY-RUN (no PUT sent; payload: $payload)"
    ok=$((ok + 1))
    continue
  fi

  if gh api -X PUT "repos/$repo/rulesets/$id" --input "$payload" >"$OUT_DIR/${slug}-${id}.result.json" 2>"$OUT_DIR/${slug}-${id}.put.err"; then
    echo "  UPDATED (payload: $payload)"
    ok=$((ok + 1))
  elif grep -q 'bypass actor limit' "$OUT_DIR/${slug}-${id}.put.err"; then
    echo "  Bypass actor limit hit; retrying with bypass_actors=[]"
    jq '.bypass_actors = []' "$payload" >"${payload%.json}.nobypass.json"
    if gh api -X PUT "repos/$repo/rulesets/$id" --input "${payload%.json}.nobypass.json" >"$OUT_DIR/${slug}-${id}.result.json" 2>"$OUT_DIR/${slug}-${id}.put.err"; then
      echo "  UPDATED with no bypass actors (${payload%.json}.nobypass.json)"
      ok=$((ok + 1))
    else
      echo "  FAILED: $(head -c 300 "$OUT_DIR/${slug}-${id}.put.err")"
      failed=$((failed + 1))
    fi
  else
    echo "  FAILED: $(head -c 300 "$OUT_DIR/${slug}-${id}.put.err")"
    failed=$((failed + 1))
  fi
done <<<"$REPOS"

echo "=============================================================="
echo "Summary: $APPLY apply=$APPLY | ok=$ok failed=$failed skipped=$skipped | artifacts in $OUT_DIR"
[[ "$failed" -eq 0 ]]
