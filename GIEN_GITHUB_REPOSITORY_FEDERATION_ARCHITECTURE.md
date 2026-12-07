# GIEN GitHub Repository Federation Architecture

**Status date:** 2026-12-07  
**Account:** OneFineStarstuff  
**Control repository:** OneFineStarstuff/OneFineStarstuff.github.io  
**Implementation status:** Architecture and bootstrap utility are being added here; creation of the six dedicated repositories remains an explicit GitHub CLI operation.

> **Simulation boundary:** GIEN and Omni-Sentinel artifacts, indices, drill results, and telemetry are fictional/simulated unless independently collected and verified. This architecture does not claim regulatory approval, production attestation, or compliance certification.

## 1. Target repository portfolio

The six repositories below are intended to be separate repositories under the OneFineStarstuff account. They are not directories inside the GitHub Pages application.

| Repository | Responsibility | Primary upstreams already present in the account |
|---|---|---|
| [gien-oscal-profiles](https://github.com/OneFineStarstuff/gien-oscal-profiles) | OSCAL catalogs, profiles, assessment plans, and validation | [OSCAL](https://github.com/OneFineStarstuff/OSCAL), [oscal-content](https://github.com/OneFineStarstuff/oscal-content) |
| [gien-policy-bundles](https://github.com/OneFineStarstuff/gien-policy-bundles) | Versioned OPA/Rego and Kyverno policies, tests, and release rules | [opa](https://github.com/OneFineStarstuff/opa), [kyverno](https://github.com/OneFineStarstuff/kyverno), [policies](https://github.com/OneFineStarstuff/policies), [policy-controller](https://github.com/OneFineStarstuff/policy-controller) |
| [gien-evidence-ledger](https://github.com/OneFineStarstuff/gien-evidence-ledger) | Attestation envelopes, signatures, provenance, and verification reports | [cosign](https://github.com/OneFineStarstuff/cosign), [attestation](https://github.com/OneFineStarstuff/attestation), [slsa](https://github.com/OneFineStarstuff/slsa) |
| [gien-observability](https://github.com/OneFineStarstuff/gien-observability) | OpenTelemetry configuration, dashboards, telemetry schemas, and alert rules | [opentelemetry-collector](https://github.com/OneFineStarstuff/opentelemetry-collector), [grafana](https://github.com/OneFineStarstuff/grafana) |
| [gien-ai-evaluation](https://github.com/OneFineStarstuff/gien-ai-evaluation) | Prompt evaluations, drift tests, red-team suites, and evaluation result schemas | [promptfoo](https://github.com/OneFineStarstuff/promptfoo), [evidently](https://github.com/OneFineStarstuff/evidently), [responsible-ai-toolbox](https://github.com/OneFineStarstuff/responsible-ai-toolbox) |
| [gien-devsecops](https://github.com/OneFineStarstuff/gien-devsecops) | GitHub Actions, security scanning, SBOM workflows, and evidence-gated release controls | [scorecard](https://github.com/OneFineStarstuff/scorecard), [osv-scanner](https://github.com/OneFineStarstuff/osv-scanner), [trivy](https://github.com/OneFineStarstuff/trivy), [cdxgen](https://github.com/OneFineStarstuff/cdxgen), [renovate](https://github.com/OneFineStarstuff/renovate), [dependency-review-action](https://github.com/OneFineStarstuff/dependency-review-action) |

The upstream repositories listed above are existing account repositories. They remain separate from the six GIEN-owned configuration and integration repositories. Keep upstream forks synchronized and avoid modifying upstream engine code unless a documented patch is necessary.

## 2. Repository layouts

### 2.1 gien-oscal-profiles

~~~text
catalogs/          # Source catalogs; record upstream version and checksum
profiles/          # Tailored control profiles and parameter settings
assessment-plans/  # Assessment objectives, tasks, and evidence expectations
validation/        # Schema checks, semantic checks, fixtures, and reports
~~~

Use official OSCAL schemas and source content as the baseline. Keep GIEN-specific tailoring in separately named files. Do not edit generated content in place where the upstream project expects edits to be made in source files.

### 2.2 gien-policy-bundles

~~~text
opa/      # Rego packages, data schemas, and policy metadata
kyverno/  # Admission and background policies
tests/    # Unit, conformance, negative, and regression tests
~~~

Every policy must have an owner, scope, rationale, test fixtures, version, and failure behavior. Default to deny for release-critical evidence gates only where the service can safely fail closed; document operational exceptions and break-glass controls.

### 2.3 gien-evidence-ledger

~~~text
attestations/  # Signed or explicitly simulated attestation envelopes
signatures/    # Signature verification metadata; never commit private keys
provenance/    # Build provenance, SBOM references, and source lineage
verification/  # Verification policies, results, and reproducible checks
~~~

Store public verification material and sanitized evidence only. Private keys, tokens, credentials, raw confidential telemetry, and personal data must never be committed. A SHA-384 digest or demo HMAC is not equivalent to a production digital signature, a hardware-rooted attestation, or a remote immutable-retention control.

### 2.4 gien-observability

~~~text
otel/       # Collector pipelines, receivers, processors, exporters
dashboards/ # Versioned dashboards and panel definitions
telemetry/  # Event schemas, metric definitions, and synthetic fixtures
alerts/     # Alert rules, routing metadata, and runbook references
~~~

Each metric needs a name, unit, source, sampling cadence, freshness bound, aggregation window, owner, and quality state. Mark synthetic measurements explicitly. G-SRI, PCR_MATCH, and Object Lock checks must not be reported as live evidence unless their sources and verification records are connected and validated.

### 2.5 gien-ai-evaluation

~~~text
prompt-evaluations/  # Versioned evaluation prompts and expected criteria
drift-tests/         # Data, feature, model, and behavior drift tests
red-team-tests/      # Authorized adversarial test cases and safe fixtures
evaluation-results/  # Schemas, summary reports, and sanitized fixtures
~~~

Record the model/provider/version, evaluation dataset version, test code revision, timestamp, result status, limitations, and reviewer. Keep sensitive prompts and personal data out of public fixtures. Treat benchmark scores as context-specific evidence, not a universal safety guarantee.

### 2.6 gien-devsecops

~~~text
github-actions/      # Reusable workflows and workflow policy
security-scanning/   # Secret, dependency, container, and code scanning
sbom/                # CycloneDX or SPDX generation and validation
release-gates/       # Policy checks, provenance checks, and attestations
~~~

Pin third-party Actions to reviewed full commit SHAs for hardened workflows. Generate SBOMs for released artifacts, verify provenance and signatures, retain workflow evidence, and protect release branches with required reviews and status checks.

## 3. Evidence contract shared by the portfolio

Every durable evidence record should carry, where applicable:

- evidence_id: stable unique identifier.
- subject: artifact, model, control, deployment, or monitored service.
- source_uri and source_revision: immutable source reference.
- collected_at and observed_window: UTC timestamps.
- collector and collector_version: collection provenance.
- schema_version: versioned record schema.
- digest_algorithm and digest: integrity digest; state the algorithm.
- signature and verification_result: present only when real signature verification occurred.
- evidence_class: SIMULATED, TEST, or PRODUCTION_VERIFIED.
- limitations, reviewer, and retention_reference.

Never infer PRODUCTION_VERIFIED from a passing unit test, a local digest, a mock PCR value, or a simulated Object Lock response.

## 4. Security and governance defaults

1. **Private by default.** The bootstrap script creates private repositories. Change visibility only after a data-classification review.
2. **No secrets in Git.** Use GitHub Actions secrets or an external secret manager; commit only non-secret examples.
3. **Protected releases.** Require pull requests, CODEOWNERS review, required checks, and restricted release permissions.
4. **Reproducible artifacts.** Record source revision, build workflow, tool versions, SBOM, provenance, and verification outcomes.
5. **Upstream separation.** Track upstream forks independently; GIEN repositories contain configuration, profiles, tests, and integration logic.
6. **Evidence quality.** Distinguish missing, stale, simulated, test, failed, and verified evidence.
7. **Privacy.** Minimize personal data; use synthetic or properly anonymized fixtures. Apply retention and access controls before importing any real records.
8. **Change control.** Record decision rationale, risk, owner, test evidence, rollback path, and approval for policy changes.

## 5. Initial release gates

A repository should not be treated as operationally ready until its maintainers have configured and tested:

- default-branch protection and required pull-request reviews;
- secret scanning and push protection where available;
- dependency review, vulnerability scanning, and update automation;
- SBOM generation and validation for released artifacts;
- signed release artifacts and verifiable provenance;
- policy unit tests and negative tests;
- schema validation and reproducible CI;
- alert routing, escalation ownership, and a tested rollback procedure.

These are target controls. Their presence in this document does not mean they are enabled on any GitHub repository.

## 6. Creation and bootstrap

The account contains upstream repositories/forks for the foundation projects listed above. The six gien-* repositories are separate planned repositories and were not present in the connected-account inventory at the time of this architecture update.

Run the bootstrap utility from a local clone of this repository after installing and authenticating GitHub CLI:

~~~bash
gh auth login
git config --global user.name "Your GitHub display name"
git config --global user.email "YOUR_GITHUB_NOREPLY_EMAIL"
bash scripts/bootstrap-gien-repositories.sh
~~~

The script defaults to private visibility, creates only missing repositories, skips repositories that already exist, refuses to overwrite existing local work directories, and pushes a single initial scaffold commit to each newly created repository. Set GIEN_REPO_VISIBILITY=public only after reviewing every file for confidential information.

## 7. Repository ownership and operational model

| Workstream | Accountable owner | Required reviewers |
|---|---|---|
| OSCAL profiles | Governance architecture maintainer | Control owner and validation reviewer |
| Policy bundles | Policy engineering maintainer | Security reviewer and service owner |
| Evidence ledger | Evidence/provenance maintainer | Cryptographic assurance reviewer |
| Observability | SRE/telemetry maintainer | Metric owner and incident-response reviewer |
| AI evaluation | AI assurance maintainer | Model owner and independent evaluator |
| DevSecOps | Platform security maintainer | Release manager and repository maintainer |

Assign named owners in CODEOWNERS after repository creation. Until then, these are role definitions, not assignments to actual people.

## 8. Relationship to the GIEN supervisory interface

OneFineStarstuff.github.io remains the supervisory interface and documentation entry point. It should consume versioned outputs from the six repositories rather than become a storage location for secrets or unfiltered operational evidence.

The intended flow is:

~~~text
OSCAL profiles ─┐
Policy bundles ─┤
Evidence ledger ┤
Observability ──┼─> validation and release gates ─> GIEN supervisory interface
AI evaluation ──┤
DevSecOps ──────┘
~~~

All live integrations must expose provenance, freshness, error state, and evidence class. Until those integrations are implemented and verified, dashboards must display explicit simulation or data-unavailable labels.
