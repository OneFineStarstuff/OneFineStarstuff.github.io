#!/usr/bin/env bash
set -uo pipefail

# Drift check for the baseline "Default branch protection" ruleset on the public
# OneFineStarstuff forks managed by scripts/reconcile_public_fork_rulesets.sh.
#
# Expected per fork:
# - exactly the baseline rule set: deletion, non_fast_forward,
#   required_linear_history, pull_request
# - pull_request: 1 required approval, stale reviews dismissed on push,
#   code-owner review off, merge/squash/rebase allowed, no extra reviewers
# - enforcement active on ~DEFAULT_BRANCH (exclude empty)
# - bypass_actors exactly the standard set: DeployKey (null), RepositoryRole
#   2, 4, 5, each with bypass_mode "always". Missing actors are reported as
#   missing_bypass_actors and any extra actor or wrong mode as
#   unexpected_bypass_actors.
#
# Target list comes from scripts/reconcile_public_fork_rulesets.sh --list-targets.
# Override with --repo-file <file> (one owner/repo per line).
# Exit code: 0 = no drift, 1 = drift or errors, 2 = usage/setup error.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RECONCILE="$SCRIPT_DIR/reconcile_public_fork_rulesets.sh"
REPO_FILE=""
EXPECTED_RULESET="Default branch protection"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-file) REPO_FILE="${2:?missing value for --repo-file}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

command -v gh >/dev/null 2>&1 || { echo "gh CLI is required" >&2; exit 2; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 2; }
gh auth status >/dev/null 2>&1 || { echo "Not authenticated with gh" >&2; exit 2; }

if [[ -n "$REPO_FILE" ]]; then
  [[ -r "$REPO_FILE" ]] || { echo "Cannot read repo file: $REPO_FILE" >&2; exit 2; }
  TARGETS="$(cat "$REPO_FILE")"
elif [[ -x "$RECONCILE" ]]; then
  TARGETS="$("$RECONCILE" --list-targets)"
elif [[ -f "$RECONCILE" ]]; then
  TARGETS="$(bash "$RECONCILE" --list-targets)"
else
  echo "Missing target list script: $RECONCILE" >&2
  exit 2
fi

ERR_FILE="$(mktemp "${TMPDIR:-/tmp}/fork-drift-err.XXXXXX")"
trap 'rm -f "$ERR_FILE"' EXIT

summary_file="${GITHUB_STEP_SUMMARY:-}"
add_summary() {
  if [[ -n "$summary_file" ]]; then
    printf '%s\n' "$1" >>"$summary_file"
  fi
}

jq_drift='
  def allowed_bypass:
    [
      {"actor_type": "DeployKey", "actor_id": null, "bypass_mode": "always"},
      {"actor_type": "RepositoryRole", "actor_id": 2, "bypass_mode": "always"},
      {"actor_type": "RepositoryRole", "actor_id": 4, "bypass_mode": "always"},
      {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}
    ];
  def unexpected_bypass:
    [(.bypass_actors // [])[]
      | select(. as $a
          | (allowed_bypass | any(.actor_type == $a.actor_type
              and .actor_id == $a.actor_id
              and .bypass_mode == $a.bypass_mode)) | not)
      | "\(.actor_type):\(.actor_id // "null"):\(.bypass_mode)"];
  def missing_bypass:
    (.bypass_actors // []) as $current
    | [allowed_bypass[] as $expected
       | select($current | any(.actor_type == $expected.actor_type
           and .actor_id == $expected.actor_id
           and .bypass_mode == $expected.bypass_mode) | not)
       | "\($expected.actor_type):\($expected.actor_id // "null"):\($expected.bypass_mode)"];
  [
    (if .name != "Default branch protection" then "name=\(.name)" else empty end),
    (if .target != "branch" then "target=\(.target)" else empty end),
    (if .enforcement != "active" then "enforcement=\(.enforcement)" else empty end),
    (if ((.conditions.ref_name.include // []) != ["~DEFAULT_BRANCH"])
       then "ref_include=\((.conditions.ref_name.include // []) | join(","))" else empty end),
    (if (((.conditions.ref_name.exclude // []) | length) > 0)
       then "ref_exclude=\(.conditions.ref_name.exclude | join(","))" else empty end),
    (([.rules[].type] | sort) as $types
      | if $types != (["deletion","non_fast_forward","pull_request","required_linear_history"] | sort)
         then "rules=\($types | join(","))" else empty end),
    (([.rules[] | select(.type == "pull_request")][0].parameters // {}) as $pr
      | (if $pr.required_approving_review_count != 1
           then "approvals=\($pr.required_approving_review_count)" else empty end),
        (if $pr.dismiss_stale_reviews_on_push != true
           then "dismiss_stale_reviews_on_push=\($pr.dismiss_stale_reviews_on_push)" else empty end),
        (if $pr.require_code_owner_review != false
           then "require_code_owner_review=\($pr.require_code_owner_review)" else empty end),
        (if (($pr.allowed_merge_methods // []) | sort) != ["merge","rebase","squash"]
           then "allowed_merge_methods=\(($pr.allowed_merge_methods // []) | join(","))" else empty end),
        (if (($pr.required_reviewers // []) | length) > 0
           then "required_reviewers=\(($pr.required_reviewers // []) | length)" else empty end),
        (if $pr.require_last_push_approval != false
           then "require_last_push_approval=\($pr.require_last_push_approval)" else empty end),
        (if $pr.required_review_thread_resolution != false
           then "required_review_thread_resolution=\($pr.required_review_thread_resolution)" else empty end)),
    (if ((missing_bypass) | length) > 0
       then "missing_bypass_actors=\(missing_bypass | join(","))" else empty end),
    (if ((unexpected_bypass) | length) > 0
       then "unexpected_bypass_actors=\(unexpected_bypass | join(","))" else empty end)
  ] | join("; ")
'

status_for() {
  case "$1" in
    OK) echo "OK" ;;
    DRIFT*) echo "DRIFTED" ;;
    *) echo "ERROR" ;;
  esac
}

row() {
  printf '| %s | %s | %s | %s |\n' "$1" "$2" "$3" "$4"
  add_summary "$(printf '| %s | %s | %s | %s |' "$1" "$2" "$3" "$4")"
}

header="| Repository | Status | Ruleset | Drift |
|---|---|---|---|"
echo "$header"
add_summary "## Fork ruleset drift check"
add_summary ""
add_summary "$header"

ok=0 drifted=0 errors=0

while IFS= read -r repo; do
  repo="${repo//$'\r'/}"
  [[ -z "$repo" || "$repo" == \#* ]] && continue
  repo="${repo#/}"
  repo="${repo%/}"
  if [[ "$repo" != */* ]]; then
    row "$repo" "ERROR" "-" "invalid_target"
    errors=$((errors+1)); continue
  fi

  if ! list="$(gh api "repos/$repo/rulesets" 2>"$ERR_FILE")"; then
    row "$repo" "ERROR" "-" "get_rulesets_failed: $(head -c 100 "$ERR_FILE" | tr '\n|' ' ')"
    errors=$((errors+1)); continue
  fi
  if ! jq -e 'type == "array"' >/dev/null 2>&1 <<<"$list"; then
    row "$repo" "ERROR" "-" "unexpected_rulesets_response"
    errors=$((errors+1)); continue
  fi

  count="$(jq 'length' <<<"$list")"
  if [[ "$count" -eq 0 ]]; then
    row "$repo" "DRIFTED" "-" "no_rulesets"
    drifted=$((drifted+1)); continue
  fi

  ruleset_id="$(jq -r --arg name "$EXPECTED_RULESET" \
    '[.[] | select(.name == $name)][0].id // empty' <<<"$list")"
  if [[ -z "$ruleset_id" ]]; then
    names="$(jq -r '[.[] | .name] | join(",")' <<<"$list")"
    row "$repo" "DRIFTED" "-" "missing_ruleset:\"$EXPECTED_RULESET\" (found: $names)"
    drifted=$((drifted+1)); continue
  fi

  if ! detail="$(gh api "repos/$repo/rulesets/$ruleset_id" 2>"$ERR_FILE")"; then
    row "$repo" "ERROR" "$ruleset_id" "get_ruleset_failed: $(head -c 100 "$ERR_FILE" | tr '\n|' ' ')"
    errors=$((errors+1)); continue
  fi

  drift="$(jq -r "$jq_drift" <<<"$detail" 2>&1)" || {
    row "$repo" "ERROR" "$ruleset_id" "jq_failed: $(head -c 100 <<<"$drift" | tr '\n|' ' ')"
    errors=$((errors+1)); continue
  }

  if [[ -n "$drift" ]]; then
    row "$repo" "DRIFTED" "$ruleset_id" "$drift"
    drifted=$((drifted+1))
  else
    row "$repo" "OK" "$ruleset_id" "none"
    ok=$((ok+1))
  fi
done <<<"$TARGETS"

summary="**Fork ruleset drift summary:** ok=$ok drifted=$drifted errors=$errors"
echo ""
echo "$summary"
add_summary ""
add_summary "$summary"

if [[ "$drifted" -ne 0 || "$errors" -ne 0 ]]; then
  exit 1
fi
