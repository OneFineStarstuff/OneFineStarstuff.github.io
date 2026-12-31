#!/usr/bin/env bash
set -uo pipefail

# Read-only drift check for the "#First Ruleset" branch rulesets across the
# OneFineStarstuff repositories. Exits non-zero if any ruleset drifts from the
# expected state or cannot be read.
#
# Expected state (matches scripts/apply_repo_rulesets.sh):
# - enforcement: active
# - ref_name.include: ["~DEFAULT_BRANCH"], exclude: []
# - no required_deployments rule
# - pull_request.required_approving_review_count: 0
# - bypass actors only from the allowed set: DeployKey, RepositoryRole
#   maintain(2), admin(4) and write(5), each with bypass_mode "always"
#
# Authentication uses GH_TOKEN (or an existing `gh auth login` session) with
# read access to repository Administration / rulesets. Set the repository or
# organization secret RULESET_AUDIT_TOKEN to enable the scheduled workflow.

REPO_FILE=""

usage() {
  cat <<'USAGE'
Usage: scripts/check_repo_rulesets.sh [--repo-file <file>] [-h|--help]

  --repo-file <f>   Read "owner/repo ruleset_id" lines from <f> instead of the built-in list
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --repo-file) REPO_FILE="${2:?missing value for --repo-file}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v gh >/dev/null 2>&1 || { echo "gh CLI is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }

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

drift_details() {
  jq -r '
    [
      (if .enforcement != "active" then "enforcement=\(.enforcement)" else empty end),
      (if (.conditions.ref_name.include // []) != ["~DEFAULT_BRANCH"]
         then "ref_include=\((.conditions.ref_name.include // []) | join(","))"
         else empty end),
      (if ((.conditions.ref_name.exclude // []) | length) > 0
         then "ref_exclude=\(.conditions.ref_name.exclude | join(","))"
         else empty end),
      (if ([.rules[].type] | index("required_deployments")) != null
         then "required_deployments present" else empty end),
      (if ([.rules[] | select(.type == "pull_request") | .parameters.required_approving_review_count][0] // 0) != 0
         then "approvals=\([.rules[] | select(.type == "pull_request") | .parameters.required_approving_review_count][0])"
         else empty end),
      ([
        {"actor_type": "DeployKey", "actor_id": null, "bypass_mode": "always"},
        {"actor_type": "RepositoryRole", "actor_id": 2, "bypass_mode": "always"},
        {"actor_type": "RepositoryRole", "actor_id": 4, "bypass_mode": "always"},
        {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}
      ] as $allowed
      | [(.bypass_actors // [])[]
         | select(. as $a
             | ($allowed | any(.actor_type == $a.actor_type
                 and .actor_id == $a.actor_id
                 and .bypass_mode == $a.bypass_mode)) | not)
         | "\(.actor_type):\(.actor_id // "null"):\(.bypass_mode)"
        ] as $unexpected
      | if ($unexpected | length) > 0
         then "unexpected_bypass_actors=\($unexpected | join(","))" else empty end)
    ] | join("; ")
  '
}

summary_file="${GITHUB_STEP_SUMMARY:-}"
line() { printf '%s\n' "$1"; [[ -n "$summary_file" ]] && printf '%s\n' "$1" >>"$summary_file"; }

line "| Repository | Ruleset | Status | Drift |"
line "|---|---|---|---|"

ok=0
drifted=0
errors=0

while read -r repo id; do
  [[ -z "${repo:-}" || "$repo" == \#* ]] && continue
  err_file="$(mktemp)"
  if ! ruleset_json="$(gh api "repos/$repo/rulesets/$id" 2>"$err_file")"; then
    reason="$(head -c 200 "$err_file" | tr '\n|' '  ')"
    rm -f "$err_file"
    line "| \`$repo\` | $id | ERROR | $(printf '%s' "$reason" | sed 's/|/\\|/g') |"
    errors=$((errors + 1))
    continue
  fi
  rm -f "$err_file"

  drift="$(printf '%s' "$ruleset_json" | drift_details)"

  if [[ -z "$drift" ]]; then
    line "| \`$repo\` | $id | OK | none |"
    ok=$((ok + 1))
  else
    line "| \`$repo\` | $id | DRIFT | $(printf '%s' "$drift" | sed 's/|/\\|/g') |"
    drifted=$((drifted + 1))
  fi
done <<<"$REPOS"

line ""
line "**Ruleset drift summary:** ok=$ok drifted=$drifted errors=$errors"

if [[ "$drifted" -ne 0 || "$errors" -ne 0 ]]; then
  exit 1
fi
