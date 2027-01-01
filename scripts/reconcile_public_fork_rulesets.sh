#!/usr/bin/env bash
set -u

# Reconciles default-branch rulesets on the 41 public OneFineStarstuff forks.
#
# Modes:
#   --list-targets   Print target repositories (owner/repo)
#   --audit          (default) Read-only report; makes no changes
#   --apply          Create missing baseline rulesets and align bypass actors
#
# Behavior:
# - Repos with no rulesets get the "Default branch protection" baseline ruleset
#   (PR required with 1 approval, no deletions, no force pushes, linear history)
#   and the standard bypass actor set: DeployKey + RepositoryRole
#   maintain/admin/write (IDs 2, 4, 5), all bypass_mode "always".
# - Repos that already have rulesets are never given a second baseline; only
#   the bypass actors of existing default-branch rulesets are aligned when
#   they differ from the standard set.
# - Re-running --apply is a no-op once every target is compliant.
#
# Auth: uses GH_TOKEN if set, otherwise an existing `gh auth login` session.
# The token needs repository Administration read/write access on each repo.
# Logs are written to $TMPDIR/reconcile-rulesets/reconcile-<timestamp>.log
# (override with --log-dir). Exit code is 1 if any repo failed.

MODE="audit"
REPO_FILE=""
LOG_DIR="${TMPDIR:-/tmp}/reconcile-rulesets"

usage() {
  cat <<'USAGE'
Usage: scripts/reconcile_public_fork_rulesets.sh [--audit|--apply|--list-targets]
                                                  [--repo-file <file>] [--log-dir <dir>]

  --audit           Read-only drift report (default)
  --apply           Create/update rulesets
  --list-targets    Print target "owner/repo" lines and exit
  --repo-file <f>   Use an alternate target list instead of the built-in 41
  --log-dir <dir>   Directory for run logs (default: $TMPDIR/reconcile-rulesets)
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --audit) MODE="audit"; shift ;;
    --apply) MODE="apply"; shift ;;
    --list-targets) MODE="list"; shift ;;
    --repo-file) REPO_FILE="${2:?missing value for --repo-file}"; shift 2 ;;
    --log-dir) LOG_DIR="${2:?missing value for --log-dir}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

TARGET_REPOS="$(cat <<'EOF'
OneFineStarstuff/openlibrary
OneFineStarstuff/laravel-tcpdf
OneFineStarstuff/codespaces-jupyter
OneFineStarstuff/github-mcp-server
OneFineStarstuff/cli
OneFineStarstuff/brew
OneFineStarstuff/alphafold3
OneFineStarstuff/pyright
OneFineStarstuff/openvsx
OneFineStarstuff/vscode
OneFineStarstuff/MCPservers
OneFineStarstuff/gpt-oss
OneFineStarstuff/supabase
OneFineStarstuff/codex
OneFineStarstuff/openai-agents-python
OneFineStarstuff/transformers
OneFineStarstuff/datasets
OneFineStarstuff/livecodes
OneFineStarstuff/governance-policy-framework
OneFineStarstuff/claude-code
OneFineStarstuff/vllm
OneFineStarstuff/MCP-Checklists
OneFineStarstuff/mcp
OneFineStarstuff/grafana
OneFineStarstuff/moltbot
OneFineStarstuff/context7
OneFineStarstuff/kubernetes
OneFineStarstuff/fastapi
OneFineStarstuff/full-stack-fastapi-template
OneFineStarstuff/SlackTextViewController
OneFineStarstuff/react-beautiful-dnd
OneFineStarstuff/notion-sdk-js
OneFineStarstuff/slack
OneFineStarstuff/magic-mcp
OneFineStarstuff/googleworkspacecli
OneFineStarstuff/skills
OneFineStarstuff/copilot-cli
OneFineStarstuff/antigravity-sdk-python
OneFineStarstuff/codeql
OneFineStarstuff/Gemma
OneFineStarstuff/nix
EOF
)"
if [[ -n "$REPO_FILE" ]]; then
  [[ -r "$REPO_FILE" ]] || { echo "Cannot read repo file: $REPO_FILE" >&2; exit 2; }
  TARGET_REPOS="$(cat "$REPO_FILE")"
fi

if [[ "$MODE" == "list" ]]; then
  printf '%s\n' "$TARGET_REPOS"
  exit 0
fi

command -v gh >/dev/null 2>&1 || { echo "gh CLI is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Not authenticated with gh. Run 'gh auth login' or set GH_TOKEN." >&2; exit 1; }

mkdir -p "$LOG_DIR" || { echo "Cannot create log dir: $LOG_DIR" >&2; exit 1; }
LOG_FILE="$LOG_DIR/reconcile-$(date -u +%Y%m%dT%H%M%SZ).log"
: >"$LOG_FILE"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/reconcile-work.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

log() {
  printf '%s\n' "$*" | tee -a "$LOG_FILE"
}

STANDARD_BYPASS_FILE="$WORK_DIR/standard-bypass.json"
cat >"$STANDARD_BYPASS_FILE" <<'JSON'
[
  {"actor_id": null, "actor_type": "DeployKey", "bypass_mode": "always"},
  {"actor_id": 2, "actor_type": "RepositoryRole", "bypass_mode": "always"},
  {"actor_id": 4, "actor_type": "RepositoryRole", "bypass_mode": "always"},
  {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
]
JSON

BASELINE_FILE="$WORK_DIR/baseline-ruleset.json"
jq -n --slurpfile bypass "$STANDARD_BYPASS_FILE" '{
  name: "Default branch protection",
  target: "branch",
  enforcement: "active",
  conditions: {ref_name: {include: ["~DEFAULT_BRANCH"], exclude: []}},
  rules: [
    {type: "pull_request", parameters: {
      required_approving_review_count: 1,
      dismiss_stale_reviews_on_push: true,
      required_reviewers: [],
      require_code_owner_review: false,
      require_last_push_approval: false,
      required_review_thread_resolution: false,
      allowed_merge_methods: ["merge", "squash", "rebase"]
    }},
    {type: "deletion"},
    {type: "non_fast_forward"},
    {type: "required_linear_history"}
  ],
  bypass_actors: $bypass[0]
}' >"$BASELINE_FILE" || { echo "Failed to build baseline payload" >&2; exit 1; }

normalize_bypass() {
  jq -c 'sort_by(.actor_type, (.actor_id // -1), .bypass_mode)
         | map({actor_id: (.actor_id // null), actor_type, bypass_mode})'
}

STANDARD_BYPASS_NORM="$(normalize_bypass <"$STANDARD_BYPASS_FILE")"

is_default_branch_ruleset() {
  jq -e --arg default_ref "refs/heads/$1" '
    .target == "branch"
    and (((.conditions.ref_name.include // []) | index("~DEFAULT_BRANCH")) != null
         or ((.conditions.ref_name.include // []) | index($default_ref)) != null)
  ' >/dev/null 2>&1
}

created=0
updated=0
ok_existing=0
skipped=0
errors=0

log "=== reconcile_public_fork_rulesets mode=$MODE $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
log "Log file: $LOG_FILE"

while IFS= read -r repo; do
  [[ -z "${repo:-}" || "$repo" == \#* ]] && continue
  repo="${repo#/}"
  repo="${repo%/}"
  [[ "$repo" == */* ]] || { log "ERROR $repo (invalid target, expected owner/repo)"; errors=$((errors+1)); continue; }

  meta_err="$WORK_DIR/meta.err"
  if ! meta="$(gh api "repos/$repo" 2>"$meta_err")"; then
    log "ERROR $repo | GET repo failed: $(head -c 200 "$meta_err" | tr '\n' ' ')"
    errors=$((errors+1)); continue
  fi
  visibility="$(jq -r '.visibility // (if .private then "private" else "public" end)' <<<"$meta")"
  archived="$(jq -r '.archived' <<<"$meta")"
  default_branch="$(jq -r '.default_branch // "main"' <<<"$meta")"
  if [[ "$visibility" != "public" ]]; then
    log "SKIP $repo | visibility=$visibility (not public)"
    skipped=$((skipped+1)); continue
  fi
  if [[ "$archived" == "true" ]]; then
    log "SKIP $repo | archived=true"
    skipped=$((skipped+1)); continue
  fi

  list_err="$WORK_DIR/list.err"
  if ! rulesets="$(gh api "repos/$repo/rulesets" 2>"$list_err")"; then
    log "ERROR $repo | GET rulesets failed: $(head -c 200 "$list_err" | tr '\n' ' ')"
    errors=$((errors+1)); continue
  fi

  count="$(jq 'length' <<<"$rulesets" 2>/dev/null)"
  if [[ -z "$count" ]]; then
    log "ERROR $repo | unexpected rulesets response"
    errors=$((errors+1)); continue
  fi

  if [[ "$count" -eq 0 ]]; then
    if [[ "$MODE" == "apply" ]]; then
      post_err="$WORK_DIR/post.err"
      if gh api -X POST "repos/$repo/rulesets" --input "$BASELINE_FILE" >"$WORK_DIR/post.out" 2>"$post_err"; then
        log "CREATED $repo | ruleset id=$(jq -r '.id // "?"' "$WORK_DIR/post.out") name=$(jq -r '.name // "?"' "$WORK_DIR/post.out") bypass=$(jq -c '[.bypass_actors[]? | "\(.actor_type):\(.actor_id // "null"):\(.bypass_mode)"]' "$WORK_DIR/post.out") default_branch=$default_branch"
        created=$((created+1))
      else
        log "FAILED $repo | POST baseline ruleset: $(head -c 300 "$post_err" | tr '\n' ' ')"
        errors=$((errors+1))
      fi
    else
      log "AUDIT $repo | NEEDS_CREATE baseline (default_branch=$default_branch, existing_rulesets=0)"
    fi
    continue
  fi

  existing_names="$(jq -r '[.[] | "\(.id):\(.name)"] | join(", ")' <<<"$rulesets")"
  default_found=0
  update_ids=()
  detail_err="$WORK_DIR/detail.err"

  while IFS= read -r rid; do
    [[ -z "$rid" ]] && continue
    if ! detail="$(gh api "repos/$repo/rulesets/$rid" 2>"$detail_err")"; then
      log "ERROR $repo | GET ruleset $rid failed: $(head -c 200 "$detail_err" | tr '\n' ' ')"
      errors=$((errors+1)); continue
    fi
    if ! is_default_branch_ruleset "$default_branch" <<<"$detail"; then
      continue
    fi
    default_found=1
    current_norm="$(printf '%s' "$detail" | jq -c '.bypass_actors // []' | normalize_bypass)"
    if [[ "$current_norm" != "$STANDARD_BYPASS_NORM" ]]; then
      update_ids+=("$rid")
    fi
  done < <(jq -r '.[].id' <<<"$rulesets")

  if [[ "$default_found" -eq 0 ]]; then
    log "SKIP $repo | existing rulesets without default-branch rule ($existing_names)"
    skipped=$((skipped+1)); continue
  fi

  if [[ "${#update_ids[@]}" -eq 0 ]]; then
    log "${MODE^^} $repo | COMPLIANT existing default-branch ruleset(s) ($existing_names)"
    ok_existing=$((ok_existing+1))
    continue
  fi

  if [[ "$MODE" == "audit" ]]; then
    log "AUDIT $repo | NEEDS_BYPASS_UPDATE ruleset_ids=${update_ids[*]} ($existing_names)"
    continue
  fi

  repo_failed=0
  for rid in "${update_ids[@]}"; do
    detail="$(gh api "repos/$repo/rulesets/$rid" 2>"$detail_err")" || {
      log "FAILED $repo | ruleset $rid re-fetch failed: $(head -c 200 "$detail_err" | tr '\n' ' ')"
      repo_failed=1; continue
    }
    payload_file="$WORK_DIR/update-$rid.json"
    if ! jq --slurpfile bypass "$STANDARD_BYPASS_FILE" '{
        name: .name,
        target: .target,
        enforcement: .enforcement,
        conditions: .conditions,
        rules: [.rules[] | if has("parameters") then .parameters |= with_entries(select(.value != null)) else . end],
        bypass_actors: $bypass[0]
      }' <<<"$detail" >"$payload_file"; then
      log "FAILED $repo | ruleset $rid payload build failed"
      repo_failed=1; continue
    fi
    put_err="$WORK_DIR/put.err"
    if gh api -X PUT "repos/$repo/rulesets/$rid" --input "$payload_file" >"$WORK_DIR/put.out" 2>"$put_err"; then
      log "UPDATED $repo | ruleset $rid bypass=$(jq -c '[.bypass_actors[]? | "\(.actor_type):\(.actor_id // "null"):\(.bypass_mode)"]' "$WORK_DIR/put.out")"
      updated=$((updated+1))
    else
      log "FAILED $repo | ruleset $rid PUT failed: $(head -c 300 "$put_err" | tr '\n' ' ')"
      repo_failed=1
    fi
  done
  [[ "$repo_failed" -ne 0 ]] && errors=$((errors+1))
done <<<"$TARGET_REPOS"

log "=== Summary mode=$MODE created=$created updated=$updated compliant=$ok_existing skipped=$skipped errors=$errors ==="
log "Log file: $LOG_FILE"

if [[ "$errors" -ne 0 ]]; then
  exit 1
fi
