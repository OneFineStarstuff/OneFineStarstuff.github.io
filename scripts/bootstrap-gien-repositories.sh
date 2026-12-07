#!/usr/bin/env bash
set -Eeuo pipefail

OWNER="\${GITHUB_OWNER:-OneFineStarstuff}"
VISIBILITY="\${GIEN_REPO_VISIBILITY:-private}"
DEFAULT_BRANCH="\${GIEN_DEFAULT_BRANCH:-main}"
WORK_ROOT="\${GIEN_WORK_ROOT:-\${XDG_CACHE_HOME:-$HOME/.cache}/gien-workspaces}"

case "$VISIBILITY" in
  private|public) ;;
  *) echo "GIEN_REPO_VISIBILITY must be 'private' or 'public'." >&2; exit 2 ;;
esac

for command_name in gh git; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "Required command not found: $command_name" >&2
    exit 127
  }
done

gh auth status >/dev/null
mkdir -p "$WORK_ROOT"

repo_names=(
  gien-oscal-profiles
  gien-policy-bundles
  gien-evidence-ledger
  gien-observability
  gien-ai-evaluation
  gien-devsecops
)

description_for() {
  case "$1" in
    gien-oscal-profiles) echo "GIEN OSCAL catalogs, tailored profiles, assessment plans, and validation." ;;
    gien-policy-bundles) echo "GIEN versioned OPA/Rego and Kyverno policy bundles with tests." ;;
    gien-evidence-ledger) echo "GIEN evidence envelopes, signatures, provenance, and verification records." ;;
    gien-observability) echo "GIEN OpenTelemetry pipelines, dashboards, telemetry schemas, and alert rules." ;;
    gien-ai-evaluation) echo "GIEN prompt evaluations, drift tests, red-team suites, and result schemas." ;;
    gien-devsecops) echo "GIEN DevSecOps workflows, security scanning, SBOM, and release gates." ;;
    *) echo "GIEN governance workspace." ;;
  esac
}

directories_for() {
  case "$1" in
    gien-oscal-profiles) printf '%s\n' catalogs profiles assessment-plans validation ;;
    gien-policy-bundles) printf '%s\n' opa kyverno tests ;;
    gien-evidence-ledger) printf '%s\n' attestations signatures provenance verification ;;
    gien-observability) printf '%s\n' otel dashboards telemetry alerts ;;
    gien-ai-evaluation) printf '%s\n' prompt-evaluations drift-tests red-team-tests evaluation-results ;;
    gien-devsecops) printf '%s\n' github-actions security-scanning sbom release-gates ;;
  esac
}

readme_for() {
  local name="$1"
  case "$name" in
    gien-oscal-profiles)
      cat <<'EOF'
# GIEN OSCAL Profiles

Purpose: maintain versioned OSCAL catalogs, GIEN-tailored profiles, assessment plans, and validation artifacts.

## Directories
- catalogs/: source catalogs and pinned upstream references
- profiles/: tailored control profiles
- assessment-plans/: assessment objectives and evidence expectations
- validation/: schema, semantic, and regression validation

Prefer source-driven changes and preserve upstream lineage. Record schema versions, source revisions, and checksums. GIEN material is a fictional governance simulation unless explicitly marked otherwise with independently verifiable evidence.
EOF
      ;;
    gien-policy-bundles)
      cat <<'EOF'
# GIEN Policy Bundles

Purpose: maintain tested OPA/Rego and Kyverno policy packages for GIEN governance workflows.

## Directories
- opa/: Rego policies and policy data schemas
- kyverno/: Kubernetes policy definitions
- tests/: positive, negative, conformance, and regression tests

Every policy requires an owner, scope, rationale, version, test fixtures, and documented failure behavior. Do not deploy a policy to production solely because it passes local tests.
EOF
      ;;
    gien-evidence-ledger)
      cat <<'EOF'
# GIEN Evidence Ledger

Purpose: organize evidence envelopes, signature metadata, provenance references, and verification outputs.

## Directories
- attestations/
- signatures/
- provenance/
- verification/

Never commit private keys, credentials, tokens, personal data, or raw confidential telemetry. A digest or demo HMAC is not a production digital signature or hardware-rooted attestation. Label simulated artifacts explicitly.
EOF
      ;;
    gien-observability)
      cat <<'EOF'
# GIEN Observability

Purpose: version OpenTelemetry pipelines, dashboards, telemetry schemas, and alert rules for the GIEN simulation and verified integrations.

## Directories
- otel/
- dashboards/
- telemetry/
- alerts/

Every metric must define source, unit, cadence, freshness bound, aggregation window, owner, and evidence class. Synthetic metrics must remain visibly marked SIMULATED.
EOF
      ;;
    gien-ai-evaluation)
      cat <<'EOF'
# GIEN AI Evaluation

Purpose: maintain versioned prompt evaluations, drift tests, authorized red-team tests, and evaluation result schemas.

## Directories
- prompt-evaluations/
- drift-tests/
- red-team-tests/
- evaluation-results/

Record model/version, dataset revision, test-code revision, timestamp, result, limitations, and reviewer. Do not publish personal data, secrets, sensitive prompts, or unreviewed exploit content.
EOF
      ;;
    gien-devsecops)
      cat <<'EOF'
# GIEN DevSecOps

Purpose: centralize reusable GitHub Actions, security-scanning configuration, SBOM workflows, and evidence-gated release controls.

## Directories
- github-actions/
- security-scanning/
- sbom/
- release-gates/

Pin third-party Actions to reviewed full commit SHAs in hardened workflows. Generate and validate an SBOM, verify provenance and signatures, retain CI evidence, and require protected release approvals.
EOF
      ;;
  esac
}

for repo in "\${repo_names[@]}"; do
  full_name="$OWNER/$repo"
  work_dir="$WORK_ROOT/$repo"

  if gh repo view "$full_name" >/dev/null 2>&1; then
    echo "SKIP: $full_name already exists; no repository content was changed."
    continue
  fi

  if [[ -e "$work_dir" ]]; then
    echo "STOP: local work directory already exists: $work_dir" >&2
    echo "Review or move it manually; the bootstrapper will not overwrite local data." >&2
    exit 3
  fi

  mkdir -p "$work_dir"
  git -C "$work_dir" init --initial-branch="$DEFAULT_BRANCH" >/dev/null
  readme_for "$repo" > "$work_dir/README.md"

  while IFS= read -r directory; do
    [[ -n "$directory" ]] || continue
    mkdir -p "$work_dir/$directory"
    : > "$work_dir/$directory/.gitkeep"
  done < <(directories_for "$repo")

  cat > "$work_dir/.gitignore" <<'EOF'
.env
.env.*
!.env.example
*.log
*.tfstate
*.tfstate.*
.DS_Store
.vscode/
.idea/
__pycache__/
.pytest_cache/
node_modules/
dist/
build/
coverage/
EOF

  cat > "$work_dir/SECURITY.md" <<'EOF'
# Security Policy

Do not disclose credentials, private keys, personal data, or sensitive operational evidence in issues or pull requests.

Report suspected vulnerabilities through GitHub's private vulnerability reporting feature for this repository, where enabled. If private reporting is unavailable, contact the repository owner through a private channel. Do not publish exploit details before coordinated remediation.

Security findings and control status must be evidence-based. A scan result is not, by itself, proof that a system is secure.
EOF

  cat > "$work_dir/CONTRIBUTING.md" <<'EOF'
# Contributing

1. Open an issue for substantial changes and identify the affected control, policy, schema, or workflow.
2. Submit changes through a pull request with rationale, test evidence, source revisions, and rollback notes.
3. Include positive and negative tests for enforcement changes.
4. Keep secrets, personal data, and confidential raw telemetry out of the repository.
5. Label all synthetic data and simulation outputs explicitly.
6. Do not describe draft artifacts as production-verified or regulator-approved.
EOF

  if ! git config --get user.name >/dev/null || ! git config --get user.email >/dev/null; then
    echo "Git author identity is not configured. Set git config --global user.name and user.email, then rerun." >&2
    exit 4
  fi

  git -C "$work_dir" add .
  git -C "$work_dir" commit -m "chore: initialize GIEN governance workspace" >/dev/null

  visibility_flag="--$VISIBILITY"
  gh repo create "$full_name" "$visibility_flag" \
    --description "$(description_for "$repo")" \
    --source "$work_dir" \
    --remote origin \
    --push

  echo "CREATED: https://github.com/$full_name"
done

echo "Bootstrap completed. Configure branch protection, required reviews, secret scanning, dependency review, and release controls before treating any repository as operational."
