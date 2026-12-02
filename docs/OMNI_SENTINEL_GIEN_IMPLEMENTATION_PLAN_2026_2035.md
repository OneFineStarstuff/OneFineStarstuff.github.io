# Omni-Sentinel / GIEN AI Governance Platform
## Implementation Plan, Control-Loop Catalogue, and Safety Roadmap (2026–2035)

**Document ID:** GIEN-OS-IMPL-2026-001  
**Status:** Proposed implementation baseline — review required  
**Baseline reviewed:** 2026-12-02  
**Repository baseline:** `main` at `709f8bd1e6a89f886ff450cf9d4a7090e86cff3c`  
**Scope:** GIEN Governance Platform, Omni-Sentinel Cognitive Execution
Environment, Sentinel v2.4 supervisory services, and supporting evidence
pipelines.

> **Simulation and assurance notice.** GIEN and Omni-Sentinel are fictional
  governance simulations. Repository dashboards contain static fixtures,
  generated values, and simulated evidence. This plan does not assert that the
  platform is deployed in production, that hardware attestation is connected,
  that a real S3 Object Lock bucket has been verified, or that any regulator has
  accepted its outputs. Labels such as `COMPLIANT`, `VERIFIED`, and `GREEN` must
  be tied to explicit evidence and verification status before they are used for
  operational or regulatory claims.

---

## 1. Executive implementation decision

The repository already has meaningful frontend and governance foundations. The
next engineering step is not to add more isolated pages. It is to establish one
evidence contract shared by telemetry, compliance, prompt governance, RAG
evaluation, policy decisions, cryptographic audit records, and regulatory
exports.

**Recommended order**

1. Stabilise runtime behaviour, release controls, and test discovery.
2. Define typed evidence envelopes, provenance, freshness, risk metric
   definitions, and status semantics.
3. Connect compliance mappings, OSCAL validation, and server-side OPA decisions
   to that contract.
4. Upgrade PromptArchitect and RAG observability from illustrative panels into
   governed, versioned workflows.
5. Implement durable WORM storage and verifiable key custody; then connect
   actual TEE/TPM attestation evidence.
6. Add advanced privacy proofs and AGI/ASI assurance only after the preceding
   evidence and operational controls are independently testable.

The release principle is **evidence before assertion**: a dashboard can display
a measured value only when it can show its source, time window, transformation
version, verification result, and applicable policy version. Missing or stale
critical evidence produces an explicit `UNKNOWN`, `STALE`, or `UNVERIFIED`
state. It must not be converted to `GREEN`.

## 2. Repository findings and implementation baseline

The following findings come from source inspection at the stated baseline and
the open runtime-fix branch. They describe repository code, not a production
installation.

| Area | Existing implementation | Gap / required treatment |
|---|---|---|
| Application shell | `gien-platform/src/App.tsx` routes telemetry, compliance, PromptArchitect, RAG, export, frameworks, alerts, and governance pages | Keep one canonical SPA and avoid parallel pages with conflicting schemas |
| Compliance | `ComplianceMatrix.tsx` filters framework fixtures, shows statuses/control counts/OSCAL flags/OPA counts, exports CSV | Fixture-backed values need evidence references, assessment scope, assessor, freshness, and status provenance |
| Risk telemetry | `SystemicRiskTelemetry.tsx` renders risk-index fixtures, gauges, sparklines, and CSV/JSON exports | Window and Merkle-root examples are static; all risk values need a signed snapshot or a visible simulation label |
| Regulatory export | `RegulatorExport.tsx` builds Markdown and print/PDF views from current fixture arrays | Add canonical JSON manifest, OSCAL package validation, digest verification, stable evidence references, and safe rendering |
| Prompt governance | `PromptArchitect.tsx` provides three static templates, variable fields, a simulated OPA/Rego scan, and prompt download | No durable version registry, diff workflow, evaluation history, collaboration, approvals, or production policy call is demonstrated |
| RAG monitoring | `RAGHealthMonitor.tsx` renders hard-coded metric values and an October 2026 window; its event catalog describes intended audit events | Connect metrics to sealed evaluation runs and live event sources; current metrics are fixture data |
| Policy simulation | Governance policy simulator and PromptArchitect show simulated policy results | Policy decisions used for release or execution must come from a version-pinned server-side OPA evaluation |
| OSCAL | OSCAL 1.1.2 schema artefacts and a crosswalk seed are present | Add pinned schema validation, semantic/reference validation, version compatibility tests, and end-to-end import/export tests |
| PQC audit | `PQCWormLoggerV2` builds in-memory batches, creates ML-DSA-65 signatures, links payload hashes, and models retention metadata | The inspected file does not implement an S3 object write; keys are generated in process memory. Durable storage, persistent trust anchors, key custody, and external receipt verification remain unproven |
| Attestation | The 24-hour monitor's `HardwareAttestation.verify()` returns a hard-coded `True` labelled as a simulation | Must not feed a production `PCR_MATCH=TRUE` result. Replace with a verifier adapter; absent proof is `UNAVAILABLE` and fail-closed for protected actions |
| Operations | The daily operational-check script validates evidence JSON for dashboard health, G-SRI, WORM, and TEE/TPM | The script and runbook define a check; no live scheduled execution is established by their presence alone |

### 2.1 Status vocabulary

All APIs, dashboards, exports, and audit events must use one status vocabulary:

- **VERIFIED** — signature, provenance, freshness, schema, and required semantic
  checks passed for the stated object and trust boundary.
- **REPORTED** — a source supplied the assertion, but independent verification
  has not completed.
- **SIMULATED** — synthetic or fixture data; never a production observation or
  forecast.
- **INFERRED** — derived from other evidence with a recorded transformation and
  confidence statement.
- **STALE** — evidence exceeded its policy freshness limit.
- **UNVERIFIED** — evidence exists but integrity, signature, provenance, or
  trust could not be established.
- **UNAVAILABLE** — required evidence or source could not be obtained.
- **CONFLICTED** — two or more authoritative sources disagree and the conflict
  is not resolved.

A status value is not an organisational conclusion. In particular, a green badge
alone is not a compliance opinion or assurance statement.

## 3. Target architecture and trust boundaries

Use a layered architecture with strict ownership of calculations and decisions.

```mermaid
flowchart TD
  A[Source systems and model services] --> B[Collectors and adapters]
  B --> C[Evidence validation and normalisation]
  C --> D[Canonical evidence store]
  C --> E[Schema and provenance gates]
  E --> F[Metric and risk evaluation service]
  E --> G[OSCAL crosswalk and validation]
  E --> H[OPA policy decision service]
  F --> I[Alert and workflow service]
  G --> J[Regulatory package service]
  H --> I
  D --> I
  D --> K[Append-only audit event bus]
  K --> L[Merkle batch signer]
  L --> M[Durable Object Lock storage]
  I --> N[GIEN / Omni-Sentinel API]
  J --> N
  N --> O[React governance console]
  N --> P[Regulator export and verification portal]
```

### Plane separation

- **Data plane:** model requests, inference, retrieval, tool execution, and
  operational telemetry.
- **Control plane:** identity, policy decisions, permissions, risk thresholds,
  release gates, and emergency-stop authority.
- **Evidence plane:** immutable source references, validation results,
  signatures, manifests, audit events, and reproducible exports.
- **Presentation plane:** role-scoped dashboards, heatmaps, explainability
  drawers, alerts, and reports. It renders decisions; it does not calculate
  authoritative risk or decide compliance.

The console must not import privileged server, cryptographic signing, or
policy-evaluation logic. It calls typed API contracts and renders evidence.
Policy evaluation and release decisions remain server-side.

## 4. Canonical evidence and telemetry data model

Create one schema package before extending dashboards. JSON Schema is the
cross-language interchange contract; TypeScript types and Python validators
should be generated or tested against the same schema.

### 4.1 Evidence envelope

Minimum fields:

| Field | Meaning |
|---|---|
| `schema_version` | Version of the GIEN evidence envelope, independent of OSCAL version |
| `evidence_id` | Stable unique identifier |
| `tenant_id` / `system_id` | Tenant and governed system boundary |
| `evidence_type` | Metric, attestation, policy decision, evaluation, control assessment, audit batch, incident, or export |
| `source_id` / `source_version` | Collector, service, model, or external source identity and version |
| `observed_at_utc` / `generated_at_utc` | Observation time distinct from envelope creation time |
| `window_start_utc` / `window_end_utc` | Explicit evaluation window where applicable |
| `value` / `unit` | Typed value; no implicit unit conversion |
| `status` | One of the controlled statuses above |
| `provenance` | Source URI/ID, collector version, transformation version, parent evidence IDs |
| `policy_version` | Threshold, policy bundle, or crosswalk version used |
| `freshness_deadline_utc` | Maximum accepted evidence age for the consuming decision |
| `data_classification` | Public, internal, confidential, restricted, or other approved label |
| `content_digest` | Digest over canonicalised content |
| `signature` | Algorithm, key ID, signature bytes/reference, signer identity, verification result |
| `merkle` | Leaf ID, root, proof reference, batch ID; null until sealed |
| `supersedes` | Prior evidence ID when correcting a previously sealed record |

Every derived metric carries its input evidence IDs, formula version, weight
configuration, missing-data behavior, and rounding rule. The browser never
independently recomputes a supervisory index.

### 4.2 Systemic-risk metric contract

For each index (including S_sys, G-SRI, C-SRI, CGR-I, CCR-I, G-SRI-VII, A-SRI,
P-SRI, p(doom), p(doom)_kernel, Δ_drift, and Δ_OSCAL), register:

- definition, unit, directionality, owner, source systems, calculation version,
  and allowed window;
- approved baseline, amber/red/critical thresholds, hysteresis and dwell period;
- minimum evidence completeness and source freshness;
- sensitivity, uncertainty, known blind spots, and permitted interpretation;
- alert severity, deduplication key, acknowledgement owner, escalation route,
  and remediation runbook.

Do not combine slow-frequency 2035–2100+ indices with daily operational signals.
They have different observation cadence, uncertainty, and governance authority.

### 4.3 Alert lifecycle

Threshold evaluation runs in the service layer. A rule records metric ID,
operator, threshold version, dwell time, hysteresis, severity, owner, and dedupe
key. The alert state machine is:

`NORMAL → PENDING → FIRING → ACKNOWLEDGED → MITIGATING → RESOLVED`

A return below the threshold does not automatically resolve an incident until
the recovery dwell period passes and the owner records the resolution evidence.
Notification delivery may be retried; the underlying alert and its audit event
must be written first. Quiet hours and notification preferences may delay
messages but never suppress evidence or a critical audit record.

## 5. Compliance visualisation and regulatory workstream

### 5.1 Component delivery map

| Component | Product behavior | Required evidence and acceptance |
|---|---|---|
| `ComplianceMatrixPage` / `ComplianceRegulatoryMatrixPage` | Filterable framework × control matrix; per-cell detail drawer; ownership and remediation | Every cell links to provision, internal control, scope, assessment, evidence, assessor, and freshness |
| `ComplianceHeatmap` / `ComplianceHeatmapToggle` | Switch between framework, control domain, business service, and evidence freshness views | Fixed category ordering, accessible text labels, colour-independent meaning, keyboard navigation |
| `StakeholderImpactMatrix` | Maps controls and impact assessments to provider, deployer, affected people, financial entity, vendor, and supervisory authority | Impact rationale, affected population, rights/recourse, owner, evidence, and review date |
| `DetailDrawer` | Opens detailed control/evidence lineage without losing matrix context | Stable links and complete source-to-decision trace |
| `ComplianceChatbot` | Read-only, retrieval-grounded assistance for locating controls, evidence, obligations, and gaps | Citation for every material statement; source date/version; refusal when evidence is absent; no unsupervised legal conclusions |
| `OSCALAuditLog` | Search, filter, and verify imported/exported OSCAL artefacts and assessment events | Manifest digest, OSCAL model/version, validator version, signer, and event links |
| `OSCALValidationTool` | Upload/validate Catalog, Profile, SSP, Assessment Plan, Assessment Results, and POA&M artefacts | Structured errors, JSON/XML/YAML format support, schema and semantic validation, reproducible report |
| `RegulatorExport` | Builds role-specific submission package and verifiable manifest | Canonical JSON bundle, PDFs/CSV as projections, all files hashed, watermark and simulation metadata preserved |

**Heatmap semantics:** green means “evidence verified for this stated scope and
date,” not “the organisation is compliant.” Missing evidence, stale evidence,
and unassessed controls need distinct states. A combined summary must preserve
the least-assured status; it cannot average missing evidence into a green score.

### 5.2 Regulatory mapping model

Use a many-to-many versioned crosswalk:

`Framework → Provision → Control objective → Implementing control → Evidence
requirement → Assessment result → Remediation`

A crosswalk record includes jurisdiction, regulated role, applicability
condition, provision reference, control ID, mapping rationale, mapping
confidence, effective date, source URI, review owner, and supersession link. It
must distinguish direct legal duties from standard guidance, voluntary practice,
contract duties, and fictional GIEN protocol requirements.

### 5.3 Framework impact

| Framework | Governance impact | Platform adaptation |
|---|---|---|
| EU AI Act | Risk classification and role-specific duties; prohibited practices; high-risk system requirements; GPAI and transparency obligations where applicable | Record provider/deployer role, system classification, intended purpose, risk management, data governance, technical documentation, logs, human oversight, post-market monitoring, incidents, and transparency evidence |
| DORA | Financial-sector ICT risk management, incident reporting, resilience testing, third-party ICT risk, and information sharing | Add ICT asset/service inventory, dependency maps, incident timelines, resilience-test evidence, third-party registers, contractual obligations, exit plans, and supervisory reporting |
| NIST AI RMF 1.0 / AI 600-1 | Voluntary risk-management structure; GenAI-specific risk practices | Map Govern, Map, Measure, Manage to owners, evaluations, risk records, evidence, and response actions; keep voluntary guidance separate from binding law |
| ISO/IEC 42001:2023 | AI management system requirements and continual improvement | Maintain AIMS scope, policies, objectives, risk/impact processes, operational controls, monitoring, internal audit, management review, corrective action, and change history |
| GDPR | Lawfulness, purpose limitation, minimisation, accuracy, retention, security, data-subject rights, accountability, and international transfer constraints | Data inventory, purpose/legal-basis record, privacy-by-design checks, DPIA workflow where needed, minimised logs, pseudonymisation, access controls, retention schedules, and deletion/objection workflows |

**Version-sensitive EU AI Act timeline (verify against the consolidated law
before each release):** the EUR-Lex consolidated text available on 27 July 2026
reflects amendments that changed the original timetable. The current source
identifies 2 December 2026 for the specified transition relating to Article
50(2) systems placed on the market before 2 August 2026, 2 December 2027 for
relevant Annex III high-risk system obligations, and 2 August 2028 for relevant
Annex I product-related high-risk obligations. Do not rely on the older generic
“all high-risk requirements August 2026” assumption. Public-authority high-risk
systems have additional transition language. Store each legal milestone as a
source-linked, versioned record, not a hard-coded frontend date.

DORA has applied since 17 January 2025. ISO/IEC 42001 is a published
international management-system standard; certification or an AIMS control map
does not replace statutory obligations. NIST AI RMF is voluntary and AI 600-1 is
a companion Generative AI profile. OSCAL is a machine-readable control and
assessment data format, not a certification, law, or guarantee of compliance.

## 6. OSCAL 1.1.2 validation and export pipeline

Pin OSCAL 1.1.2 as the required compatibility target for artefacts in the
current migration and stored baseline. NIST records OSCAL 1.2.3 as the latest
patch release (6 August 2026); maintain a separate 1.2.3 compatibility lane
and a reviewed migration plan. Never silently validate an artefact against
whichever schema happens to be newest. The version pin is a schema compatibility
decision, not a certification or a regulatory approval.

**Validation stages**

1. Detect serialization format and document model.
2. Check exact OSCAL version and model root.
3. Validate against the pinned NIST metaschema-derived JSON Schema/XML Schema.
4. Validate required metadata, UUID changes, identifiers, timestamps, links, and
   references.
5. Resolve imports, profile tailoring, control selection, parameter values, and
   component references.
6. Validate crosswalk references and evidence URIs against the GIEN evidence
   registry.
7. Run policy checks for completeness, freshness, provenance, and required
   approval.
8. Produce a deterministic validation report with schema digest, tool version,
   input digest, errors, warnings, and remediation guidance.
9. Sign the report manifest and register the result in the audit event stream.

**Models to cover:** Catalog, Profile, System Security Plan, Component
Definition, Assessment Plan, Assessment Results, and Plan of Action and
Milestones.

**Export package:** canonical JSON manifest plus original OSCAL artefacts,
evidence index, provenance manifest, policy decision receipts, signatures,
Merkle proofs, and role-specific PDF/CSV projections. The manifest records exact
file digest, schema version, source IDs, generation timestamp, and simulation
status. An export is rejected if its manifest does not match its contents.

## 7. OPA policy scanning and policy-as-code

Move simulated scan outcomes out of production-facing decision paths. The UI may
still provide a preview, but it must label it “simulation” and link to the exact
policy test fixture.

**Policy service design**

- Rego bundles are versioned, reviewed, signed, and pinned by digest.
- Evaluation runs in the API/release control plane, not in the browser.
- Every decision record contains bundle digest, policy entrypoint, input
  evidence IDs/digests, result, decision ID, explanation codes, evaluator
  version, and timestamp.
- High-impact actions require explicit allow decisions and appropriate human
  approvals. Missing or malformed evidence is deny/hold, not implicit allow.
- Exceptions are first-class records: scope, reason, expiry, approver,
  compensating control, and evidence. No silent override.
- Unit and property tests cover positive, negative, missing, malformed, stale,
  and conflicting evidence. Add replay tests to guarantee the same pinned input
  and bundle produce the same decision.

**Starter policy gates:** source provenance verified; evidence freshness in
policy; metric thresholds within approved risk appetite; prompt version
approved; required RAG evaluations pass; TEE/TPM evidence trusted; WORM receipt
verified; OSCAL package valid; export classification permitted; approver quorum
satisfied.

## 8. PromptArchitect governance tooling

Replace the current three local template definitions with a backend-managed
registry and immutable release versions.

### 8.1 Prompt template record

Each version stores:

- template ID, semantic version, parent version, canonical digest, author,
  owner, purpose, and intended users;
- prompt body and typed variable schema (name, type, required, default policy,
  validation, classification);
- allowed models/providers, tools, retrieval sources, output schema, and
  data-handling constraints;
- linked regulations/controls, risk tier, threat model, and permitted-use
  boundaries;
- safety-lint findings, evaluation dataset/version, replay results, red-team
  results, performance metrics;
- reviewers, approvers, approval timestamps, rollout state, and rollback target.

Published versions are immutable. An edit creates a new candidate version. A
high-risk template needs separation of duties between author, reviewer, and
approver.

### 8.2 User workflow

`DRAFT → STATIC_SCAN → EVALUATION → REVIEW → APPROVED → CANARY → ACTIVE`

A failed safety scan or failed evaluation blocks promotion. Rollback points to
the prior signed version and creates a new audit event.

**Required UI:** template library, metadata editor, variable schema editor,
side-by-side diff, evaluation comparison, findings panel, approval timeline,
audit history, export, and rollback preview. Collaboration includes comments,
review assignment, and change requests; it does not allow concurrent users to
overwrite an approved version.

### 8.3 Metrics

Track pass/fail rates by golden set, refusal correctness, groundedness, citation
coverage, policy violations, tool-call scope violations, prompt-injection
resilience, latency p50/p95/p99, cost per task, token counts, and drift. Segment
metrics by template version, model/provider, task family, data class, and
deployment cohort. A metric result carries sample size and evaluation-set
digest; do not compare scores computed from different unlabelled test sets.

## 9. RAG observability and explainability

### 9.1 RAG health

Instrument ingestion, indexing, retrieval, reranking, context assembly,
generation, citation resolution, and response delivery. Required indicators:

- pipeline success and error rates;
- retrieval/generation latency p50, p95, and p99;
- retrieval relevance and context precision;
- faithfulness/groundedness and citation resolvability;
- evidence freshness and source trust-tier distribution;
- PII exposure and sensitive-data leakage findings;
- prompt-injection and corpus-poisoning test results;
- refusal correctness and unsupported-claim rate;
- index freshness, embedding/reranker versions, and source deletion propagation.

A RAG alert should identify the failing stage and source set. Quarantine only
the affected source or index partition where safe; preserve the evidence for the
quarantine decision. A pipeline that cannot prove provenance should not feed
supervisory answers.

### 9.2 Explainability record

For each material model-assisted output, retain model/version, prompt version,
request ID, applicable policies, retrieved source IDs and spans, evidence
freshness, tool calls, decision reasons, human approvals, and output digest.
Explainability panels display provenance and uncertainty. They must not imply
that a feature attribution or generated explanation is a causal proof of model
behavior.

## 10. Cryptographic audit, Merkle-DAG, and WORM durability

The inspected `PQCWormLoggerV2` currently signs canonical in-memory batches with
ML-DSA-65, keeps a hash-linked chain in process memory, and constructs a
retention metadata object. Its `bucket` value is a string, not proof of cloud
storage. The inspected code does not perform an S3 object write and generates a
signing key pair in process memory when one is not supplied. The repository
does not establish that the Python cryptographic package is a FIPS 140-validated
cryptographic module; naming an algorithm from FIPS 204 is not evidence of
module validation. The 24-hour monitor imports a separate `PQCWORMLogger` from
`pqc_worm_logger.py`, so integration with `PQCWormLoggerV2` must not be
assumed. These properties are useful for a local cryptographic demonstration
but are not a durable WORM deployment.

**Required production boundary**

1. Define a storage interface with a deterministic in-memory test adapter and a
   real S3-compatible adapter.
2. Persist signed batch payload and manifest before acknowledging commit.
3. Verify object version ID, Object Lock mode, retain-until date, bucket
   identity, and server receipt after upload.
4. Keep signing keys under approved KMS/HSM custody. Persist public trust
   anchors, key IDs, rotation records, revocation status, and algorithm
   identifiers.
5. Verify signatures and previous-batch links on a separate verifier path;
   periodically re-verify stored batches.
6. Export verification receipts with evidence ID, object key/version, digest,
   Merkle root/proof, signature algorithm, signer/key ID, and retention facts.
7. Fail closed when durable storage or verification is unavailable for an action
   that requires immutable audit.
8. Use idempotency keys and bounded retry queues. Alert on queue age, batch
   commit lag, storage errors, signature errors, and chain discontinuity.
9. Keep secrets and unnecessary personal data out of append-only envelopes. Use
   data minimisation, pseudonymous subject references, and controlled separately
   governed identity mapping so erasure/access requests are not defeated by
   embedding personal data in immutable records.

A Merkle root proves integrity relative to the committed data and trust
assumptions; it does not prove that the original observation was true, that the
collector was trustworthy, or that the cloud bucket is correctly configured.

## 11. TEE/TPM attestation and protected execution

Remove hard-coded success from any path that could be reused outside a
simulation. The monitor's current attestation stub explicitly simulates PCR
matching and returns true. The target verifier accepts a signed attestation
bundle from a defined verifier service and checks:

- node/workload identity, quote ID, verifier identity, nonce, and timestamp;
- TPM quote signature and certificate/endorsement chain;
- measured PCR values against an approved, versioned policy;
- firmware/boot and workload trust state where available;
- replay resistance, quote freshness, and revocation state;
- evidence signature, provenance, and verifier policy version.

A missing verifier, stale quote, unknown node, invalid signature, or PCR
mismatch results in `UNVERIFIED`, `STALE`, or `FAIL` and triggers
quarantine/deny for protected workloads according to policy. A simulation
adapter may return synthetic evidence only with a permanent `SIMULATED` marker
and a separate type that cannot be accepted by the production policy path.

## 12. Continuously looping and scheduled task catalogue

The following catalogue distinguishes source-code cadence from an asserted live
monitoring deployment. Values are current inspected defaults, not evidence that
the jobs are running.

| Task | Current configured cadence | Inputs / source | Current classification | Expected behavior after updates |
|---|---|---|---|---|
| Omni-Sentinel 24-hour monitor | 1-second sample; 60-second checkpoint; 300-second WORM batch commit; 24-hour default bounded run | Synthetic CPU, memory, latency, entropy/fairness values; randomised G-SRI inputs; simulated TPM/PCR result; local PQC logger | SIMULATED / bounded invocation | Replace synthetic collectors with signed adapters; use approved source freshness; commit durable object receipts; stop on deadline or SIGTERM; preserve partial batch on exit |
| RAG dashboard performance agent | 2 seconds | Current in-process dashboard KPI state | SIMULATED | Feed actual service metrics through authenticated telemetry adapter; stale feed creates alert/unknown state |
| RAG dashboard risk agent | 8 seconds | In-process risk-agent state | SIMULATED | Evaluate versioned risk snapshots; write alert record before notifications |
| RAG dashboard compliance agent | 12 seconds | In-process compliance-agent state | SIMULATED | Consume crosswalk assessments and evidence freshness; no “compliant” output without verified evidence |
| RAG dashboard governance agent | 15 seconds | In-process governance-agent state | SIMULATED | Check approvals, ownership, exceptions, and evidence completeness |
| RAG dashboard forecasting agent | 20 seconds | Simulated KPI series | SIMULATED | Forecast only from provenance-backed data; clearly separate projection from observation |
| RAG dashboard ASI synthesis loop | 10 seconds | In-process synthesis state | SIMULATED | Keep as a non-authoritative simulation until independently evaluated; no autonomous production policy changes |
| RAG dashboard state broadcast | 3 seconds | Current process KPI/adoption state | SIMULATED | Broadcast versioned snapshots with source time and stale marker; isolate clients with send failures |
| Browser risk pulse | 6 seconds | Page-owned risk endpoint/pulse target | UI poller | One active loop per page; stop on unmount/target removal; skip hidden page polling; surface stale timestamp |
| Token blacklist cleanup | 1 hour | Token store expiry data | Operational service timer | Idempotent schedule; catch/log failure; unref timer; clear on shutdown; alert on consecutive failures if service SLO requires |
| Governance workflow drift scan | Hourly cron | Repository/deployment/terraform drift evidence | Scheduled CI workflow | Scheduled run performs drift detection only; release gates and production deploy remain push/release-only |
| Perseus diagnostic | 40 samples × 500 ms default interval | Seeded diagnostic inputs | Bounded diagnostic | Finite test run; support SIGINT/SIGTERM; emit run ID and seed; never present as live monitor |
| SCP diagnostic | 40 samples × 500 ms default interval | Seeded diagnostic inputs | Bounded diagnostic | Same finite-run and evidence-label rules |
| Submission Packages UI simulations | UI interval timers while user starts the action | Local progress state | DEMONSTRATION only | Clear on completion/close/unmount; never represent as actual WORM upload or regulator transmission |
| Daily Sentinel operational evidence check | Runbook says daily; CLI default source-age limit 30 minutes and WORM commit-lag limit 900 seconds | Dashboard/API status, signed G-SRI JSON, WORM commit JSON, TPM/TEE attestation JSON | One-shot check; schedule not proven by runbook | Schedule externally with owned runner; publish timestamped JSON; fail closed when critical evidence missing, stale, unsigned, or inconsistent |
| RAGHealthMonitor UI | No active polling loop demonstrated; static October 2026 metric fixture | Hard-coded metric values, arrays, replay fixtures | SIMULATED / static | Subscribe to signed metric event stream or query sealed snapshots; expose evaluation ID, window, freshness, and provenance |

### 12.1 Operational check defaults and remediation

The current `scripts/daily_sentinel_operational_check.py` defaults to a
30-minute evidence staleness limit and a 900-second WORM commit-lag limit. It
requires G-SRI, WORM, and attestation evidence JSON; it can also check dashboard
reachability. The runbook provides a daily procedure but does not prove a daily
scheduler is deployed.

| Failed control | Required response |
|---|---|
| Dashboard/API unavailable | Mark service health unavailable, preserve last known good snapshot with its timestamp, page service owner, and do not silently reuse it as current |
| G-SRI missing, stale, unsigned, or above approved threshold | Emit risk incident; freeze affected high-impact release/action; collect replacement evidence; require risk-owner acknowledgement |
| WORM commit absent, wrong bucket, expired retention, invalid signature, or excessive lag | Hold evidence-dependent release; stop treating uncommitted records as durable; drain/replay queue idempotently; verify object version and lock receipt |
| Attestation stale, false, or invalid | Quarantine affected node/workload under policy; reject protected execution; collect a fresh quote and verifier receipt; require security owner review |
| OSCAL artefact invalid or unresolved crosswalk | Reject export; report schema/semantic errors and affected control IDs; repair in source and regenerate manifest |
| OPA deny or policy service unavailable | Deny protected action; store decision/evaluation failure; route to policy owner; exceptions require expiring, approved records |

**Loop governance:** every recurring task must have owner, purpose, source,
period, timeout, jitter/backoff, maximum concurrency, cancellation behavior,
stale policy, failure budget, alert route, audit event, and runbook. No timer
may be created without a retained handle and shutdown behavior. Never permit a
scheduled drift check to invoke a production deployment or a destructive
operation.

## 13. AGI/ASI safety and governance framework

AGI/ASI capabilities are uncertain and cannot be validated by a single benchmark
or dashboard score. Treat the following as scenario-planning controls, not a
claim that AGI or ASI exists in this system.

### 13.1 Governance authority

- **Board AI Safety / Risk Committee:** approves risk appetite, reviews
  high-consequence evaluations, and has authority to pause deployment.
- **Chief AI Officer / AI Governance owner:** accountable for the model
  lifecycle, capability-evaluation programme, and safety case.
- **CISO / Security:** owns environment isolation, identity, privileged access,
  incident response, and security testing.
- **CRO / Model Risk:** owns risk methodology, independent challenge, risk
  acceptance, and monitoring thresholds.
- **DPO / Privacy:** assesses personal-data purposes, minimisation, rights,
  retention, and cross-border processing.
- **Legal / Regulatory Affairs:** interprets applicable obligations and
  regulator communications.
- **Engineering / SRE:** implements bounded execution, observability, controls,
  rollback, and tested recovery.
- **Independent assurance / Internal Audit:** verifies evidence and control
  operation; does not self-certify engineering work.

High-impact deployment approval must be separated from model development and
from the model's own recommendation. No model can approve its own release, raise
its own risk thresholds, or authorise an exception to its containment controls.

### 13.2 Risk taxonomy and scoring

Maintain a risk register across:

1. capability escalation and unanticipated generalisation;
2. goal misgeneralisation, deceptive behavior, or oversight failure;
3. tool misuse and excessive autonomy;
4. loss of containment or boundary violation;
5. cyber, bio, chemical, physical, or other high-consequence misuse at a
   high-level risk category;
6. evaluation blind spots, reward hacking, and unreliable self-report;
7. data poisoning, retrieval compromise, and supply-chain risk;
8. systemic concentration, correlated provider failures, and critical
   infrastructure dependency;
9. labour-market, distributional, human-rights, and societal impacts;
10. geopolitical coordination, information integrity, and governance
    fragmentation.

Use a risk vector rather than one pseudo-precise probability:

- **Impact:** 1–5, with documented rationale and affected scope.
- **Likelihood:** 1–5 over a stated time horizon, based on evidence and scenario
  assumptions.
- **Exposure:** number and criticality of systems, users, and dependencies.
- **Uncertainty:** low/medium/high, with explicit missing knowledge.
- **Detectability:** how likely the event is to be detected before material
  harm.
- **Reversibility:** ability to stop, roll back, or repair the outcome.
- **Evidence confidence:** verified, mixed, weak, or absent.

A prioritisation score may sort work, but it is not a calibrated estimate of
catastrophic probability. Any high-impact/high-uncertainty case receives
independent review even when the arithmetic score is low. Record inherent risk,
controls, residual risk, owner, evidence, trend, review date, and decision
rationale.

### 13.3 Catastrophic-risk criteria and escalation

Define organisation-approved criteria before a frontier model or agent reaches a
consequential deployment stage. Escalation triggers include plausible loss of
control over privileged actions, inability to bound tool use or external
effects, an evaluation showing substantial uplift in harmful capability,
repeated circumvention of oversight, a breach of containment assumptions, or a
failure that could propagate across critical services.

For each trigger, specify the evidence required, independent evaluator, decision
authority, immediate pause conditions, notification owner, and restart criteria.
A benchmark threshold alone never auto-approves a model. If evidence is
incomplete or contradictory, pause the affected capability rollout and
commission an independent evaluation.

### 13.4 Containment and controlled execution principles

- Separate model inference from control-plane authority. Models receive scoped,
  expiring capabilities—not ambient administrative credentials.
- Apply allowlisted tools, least privilege, resource bounds, rate limits, and
  monitored network egress.
- Keep privileged state changes behind independent policy evaluation and human
  approval proportional to impact.
- Make the emergency stop independently operable from the model and its
  orchestration runtime; test it, log it, and verify recovery.
- Prevent unreviewed self-modification, automatic privilege escalation, or
  autonomous deployment.
- Use isolated evaluation environments, synthetic test data, and monitored
  connectors for higher-risk research.
- Require an independent safety case before increasing autonomy, external reach,
  or the blast radius of an action.
- Run containment and incident tabletop exercises; record assumptions that fail
  and corrective actions.

These are governance requirements. Detailed operational controls should be
implemented by the security and safety teams within approved infrastructure,
with no reliance on a language model's own description of its trustworthiness.

### 13.5 Communication protocol under uncertainty

Use one incident record with a named incident commander and a separate technical
evidence lead. Communications must distinguish confirmed facts, working
hypotheses, unknowns, and actions taken. Maintain an internal technical channel,
executive decision channel, regulatory/legal channel, affected-user
communication route, and public communication owner. Preserve evidence, minimise
disclosure of sensitive exploit or personal-data details, and follow applicable
notification duties and contractual timelines. Update stakeholders when material
facts change; do not publish unsupported probability or capability claims.

## 14. Prioritised delivery roadmap

| Phase | Target period | Priority and deliverables | Exit gate |
|---|---|---|---|
| 0 — Reliability and evidence truth | Q4 2026–Q1 2027 | Close runtime regressions; synchronise stale branches; resolve Netlify/pre-commit/DeepSource failures; create schemas, status vocabulary, metric registry, freshness policies, fixture labels, and loop catalogue | Required current-head CI passes; no critical panel can mark simulated or missing evidence as verified |
| 1 — Compliance and OSCAL | Q1–Q2 2027 | Crosswalk model, ComplianceMatrix/heatmap, stakeholder impact mapping, OSCAL 1.1.2 validator, POA&M, reproducible export manifest | Golden OSCAL positive/negative fixtures; semantic/reference tests; CSV/PDF/JSON round-trip and digest checks |
| 2 — Policy and PromptArchitect | Q2–Q3 2027 | Signed/pinned OPA bundles; server-side policy API; prompt registry/versioning/diff/review; evaluation and approval workflow | Policy replay deterministic; invalid or stale evidence fails closed; prompt version rollback and approval audit verified |
| 3 — RAG and explainability | Q3–Q4 2027 | Stage-level RAG telemetry, provenance links, freshness, golden sets, injection tests, output lineage and explanations | RAG quality gates tested against fixed datasets; missing sources quarantine or block; all displayed metrics trace to evidence |
| 4 — Durable audit and attestation | 2028 | Real S3 Object Lock adapter; durable key custody; ML-DSA signature verification; Merkle batch verifier; TEE/TPM verifier integration; incident and retention workflows | Independent end-to-end test verifies signed upload, object version, retention, chain integrity, key lifecycle, attestation replay protection |
| 5 — Privacy-preserving evidence | 2029–2031 | Selective disclosure, scoped zero-knowledge proofs where justified, privacy-preserving analytics, multi-tenant access isolation, federated verification | External cryptographic review, soundness assumptions documented, key and verifier operations tested, no claim broader than proved predicate |
| 6 — Frontier-model readiness | 2032–2035 | Capability evaluation, containment assurance, independent red team, model supply-chain risk, board-level tripwires, international incident coordination exercises | Independent safety case, tested pause/recovery, evidence-backed risk acceptance, and recurring governance review |

A date is a planning target, not a regulatory conclusion or delivery commitment.
Reassess dependencies quarterly. Do not start ZK proof implementation until a
specific disclosure problem and verification predicate are defined.

## 15. Testing, assurance, and release strategy

**Schema and data quality:** validate every evidence type; test missing fields,
invalid timestamps, future timestamps, unit mismatch, duplicate IDs, broken
parent links, stale sources, and conflicting inputs.

**Metric correctness:** unit tests for thresholds, monotonicity where defined,
hysteresis, rounding, missing data, and version migration. Property tests must
show that incomplete or untrusted inputs cannot produce a verified green state.

**OSCAL:** positive and negative fixtures for every supported model and
serialization; pinned schema digests; reference integrity; Profile resolution;
POA&M consistency; reproducible report.

**OPA:** policy unit tests, mutation tests, bundle signature tests, golden
decision replay, unavailable-service behavior, invalid schema behavior, and
exception expiry.

**Cryptographic audit:** canonicalisation determinism, signature verification,
altered payload, broken chain, reordered batch, duplicate commit, unavailable
storage, key rotation/revocation, retention receipt, and disaster recovery
tests. Run independent verification with a clean trust store.

**Attestation:** signed quote verification, invalid certificate, PCR mismatch,
wrong node, stale quote, duplicate nonce, verifier outage, revoked workload, and
simulation/production type separation.

**Prompt/RAG:** golden prompt suite, injection tests, citation resolution,
source poisoning/staleness, privacy leakage tests, refusal tests, deterministic
replay, version rollback, and evaluator disagreement analysis.

**Frontend:** component tests, keyboard and screen-reader checks,
colour-independent states, accessible heatmaps, reduced-motion behavior, no
horizontal overflow, role/tenant isolation, and safe HTML/export handling. Avoid
direct dynamic `document.write` rendering; build exports with escaped or
structured document APIs.

**Operational resilience:** timer lifecycle, repeated start/stop, overlapping
run prevention, signal handling, exception isolation, retry/backoff, load,
queue-lag, storage outage, network partition, and recovery tests.

**Release evidence:** required branch checks must pass on the exact proposed
head. Preview smoke tests, source and export manifests, security scans,
dependency review, and named owner approvals are release criteria. A status from
an older commit is not evidence for a new commit.

## 16. Implementation artefacts to add or maintain

- `schemas/evidence-envelope.schema.json` — canonical evidence payload.
- `schemas/metric-definition.schema.json` — index metadata, thresholds, units,
  ownership, and freshness.
- `governance/framework-crosswalk.yaml` — versioned legal/standard/control
  mappings.
- `governance/control-loop-catalog.yaml` — recurring task owner, interval,
  source, timeout, stop, freshness, and remediation.
- `compliance/oscal/schemas/` — pinned OSCAL schema and compatibility metadata.
- `compliance/oscal/fixtures/` — valid/invalid catalog, profile, SSP,
  assessment, and POA&M test fixtures.
- `policy/` — versioned Rego bundles, tests, and bundle metadata.
- `prompt-registry/` — prompt schema, template versions, evaluation fixtures,
  and approvals.
- `rag/evaluations/` — golden sets, replay manifests, evaluator version, and
  results.
- `audit/manifest.schema.json` — signed batch and export manifest.
- `attestation/contract.schema.json` — quote and verifier response contract.
- `docs/runbooks/` — alert response, quarantine, WORM recovery, key lifecycle,
  release, and regulator export runbooks.

## 17. Governance RACI

| Work | Accountable | Responsible | Consulted / independent challenge |
|---|---|---|---|
| Risk appetite and frontier capability gates | Board AI Safety / Risk Committee | CAIO and CRO | CISO, Legal, independent assurance |
| Metric definitions and alerts | CRO | Risk engineering / telemetry owner | Product, SRE, model risk |
| OSCAL and regulatory crosswalk | Compliance executive | Compliance engineering | Legal/regulatory affairs, Internal Audit |
| OPA policy lifecycle | CAIO / control owner | Policy engineering | CISO, risk, release engineering |
| Prompt and RAG release | CAIO / product risk owner | AI product and evaluation teams | Privacy, security, independent red team |
| WORM and cryptographic custody | CISO | Platform security / cryptographic services | Internal Audit, cloud operations |
| TEE/TPM verification | CISO | Infrastructure security | Independent assurance |
| GDPR and personal-data processing | Controller / DPO under organisational governance | Product and privacy engineering | Legal, data owners |
| Release approval | Designated release authority | Release engineering | Security, risk, compliance, system owner |

No team should independently create, assess, approve, and certify the same
high-impact control without a documented independent challenge.

## 18. Immediate engineering backlog

**P0 — current sprint**
- Fix the zero-limit history behavior in `TelemetryMonitor.get_history()` and
  retain tests for zero, negative, and positive limits.
- Keep the focused test paths explicitly in Python CI; do not accidentally
  substitute the unrelated legacy `unit_tests/` suite until its stale fixture
  references are repaired.
- Reconcile PR #299 with the current `main` lineage before treating it as
  merge-ready. Its earlier head is behind current main.
- Resolve the failing pre-commit and DeepSource JavaScript checks; inspect the
  exact findings rather than disabling hooks.
- Diagnose the Netlify build exit code from build logs or a reproducible
  local/hosted build. A generic exit code is not root-cause evidence.
- Label simulated G-SRI, PCR, RAG metrics, dashboard agents, and local WORM
  demonstration data in all views and exports.

**P1 — next**
- Introduce evidence envelope and metric schemas; add source freshness and
  signature verification statuses to frontend types.
- Replace `COMPLIANT` fixture badges with evidence-qualified assessment terms
  until an assessment record exists.
- Implement OSCAL 1.1.2 validation in CI and API; connect the validator result
  to the matrix and regulator export.
- Replace PromptArchitect's simulated scan with an explicit simulation preview
  plus a separate server-side OPA decision endpoint.

**P2 — after evidence contracts**
- Complete prompt registry/versioning/diff/review/replay.
- Wire RAG pipeline events to an immutable metric/evaluation record.
- Create the stakeholder impact matrix, accessible heatmap toggle, and read-only
  citation-grounded compliance assistant.
- Add explainability lineage and export manifests.

**P3 — independent trust services**
- Implement S3 Object Lock upload and receipt verification behind a storage
  adapter.
- Implement persistent key custody and public-key trust registry.
- Replace the TPM stub with a verified quote service; fail closed when evidence
  is absent.
- Run independent audit and recovery tests.

---

## References and version anchors

Real-world source references below are the external framework anchors used in
this design. Verify current editions, amendments, harmonised standards,
delegated acts, and jurisdictional applicability before release.

- Regulation (EU) 2024/1689, consolidated EUR-Lex text available 27 July 2026:
  <https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27>
- Regulation (EU) 2022/2554 (DORA):
  <https://eur-lex.europa.eu/eli/reg/2022/2554/oj>
- ISO/IEC 42001:2023: <https://www.iso.org/standard/42001>
- NIST AI RMF Generative AI Profile, AI 600-1:
  <https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence>
- NIST OSCAL 1.1.2 reference:
  <https://pages.nist.gov/OSCAL-Reference/models/v1.1.2/>
- NIST OSCAL release news (includes later releases):
  <https://pages.nist.gov/OSCAL/about/news/>

**Maintenance rule:** this document is an implementation plan. It must be
revised when repository evidence, external standards, or applicable law changes.
A successful build validates code paths; it does not independently establish
regulatory compliance or operational safety.
