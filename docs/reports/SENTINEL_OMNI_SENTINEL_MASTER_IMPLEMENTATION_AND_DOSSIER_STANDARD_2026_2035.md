# Sentinel / Omni-Sentinel / GIEN v2.4

<title>Sentinel / Omni-Sentinel / GIEN v2.4 — Master Implementation Specification and Daily Supervisory Dossier Standard, 2026–2035</title>

<abstract>

**Document ID:** SREXOT-SENTINEL-MASTER-2026-2035-001  
**Edition:** 1.0 — 20 December 2026  
**Scope:** Reference architecture, implementation roadmap, AI safety and governance, EAIP draft specification, risk/compliance dashboards, evidence integrity, continuous monitoring, and daily supervisory dossiers.  
**Repository evidence snapshot:** the `OneFineStarstuff` owner's GitHub Pages project repository, `main` at `da2b87dc7ab404af0329ec83538b95201dbd7241` (19 December 2026).  
**Classification:** Engineering master specification; fictional-governance simulation.

This specification defines a practical, evidence-first implementation path for the fictional Sentinel AI Governance Platform v2.4, Omni-Sentinel environment, GIEN governance mesh, and Enterprise AI Agent Interoperability Protocol (EAIP). It combines the current repository review with an implementable reference architecture, data contracts, security controls, compliance mappings, monitoring runbooks, UX patterns, and a 2026–2035 phased delivery plan.

**Evidence boundary:** GIEN, Omni-Sentinel, Sentinel-specific indices and thresholds, EAIP, treaty names, SGR-028, CFE-1.0, GIEN-ZTAI-02, the Executive Cognitive Orchestrator (ECO), and associated governance constructs are fictional design constructs. All index values, alert states, proof counts, attestation percentages, deployment counts, readiness levels, cryptographic roots, and operational results in examples are synthetic simulation placeholders unless explicitly backed by a source-controlled test or a verifiable external system record. No text in this document certifies regulatory compliance, proves a real deployment, predicts AGI/ASI arrival, or establishes a regulator-approved protocol.

The document separates four evidence states: **IMPLEMENTED** (code exists and can be inspected), **REPOSITORY-TESTED** (a named automated test passed at a stated commit), **SIMULATED** (fixture or synthetic output), and **PROPOSED** (target design not yet implemented). A green UI fixture is not a production health signal. A schema-valid OSCAL file is not a compliance certificate. A valid cryptographic proof does not establish that its inputs are true.

</abstract>

<content>

## 1. Executive direction

### 1.1 Target outcome

Build one coherent supervisory control plane that can:

1. Inventory AI models, agents, datasets, tools, services, suppliers, and deployments.
2. Establish accountable ownership, intended purpose, risk tier, autonomy limits, and legal applicability.
3. Ingest source-linked operational, model, infrastructure, security, and compliance evidence.
4. Calculate versioned risk indicators with uncertainty, data-quality status, freshness, and reproducible methodology.
5. Apply policy-as-code to deployments, tool calls, agent interactions, and evidence exports.
6. Reconcile controls to real obligations and standards using OSCAL-compatible artifacts.
7. preserve audit records with independently verifiable integrity and retention.
8. Route material decisions to named human authorities; agents can recommend or execute only within a delegated, revocable capability boundary.
9. Produce audience-appropriate daily supervisory dossiers from a closed, observed evaluation window.
10. Support scenario analysis without presenting simulated outputs as observed facts or forecasts.

The product is not a single dashboard. It is a **control plane plus evidence plane plus supervised user interface**. The user interface must never become the only place where a control exists.

### 1.2 Architecture decisions

| Decision | Required direction | Reason |
|---|---|---|
| Product baseline | Consolidate on one supported frontend and API contract | Two overlapping React applications and generated HTML prototypes create divergent data, routes, and presentation rules. |
| Source of truth | Versioned backend APIs and append-only evidence store | Static client fixtures cannot represent current system state or legal evidence. |
| Control enforcement | Server-side authorization and policy decision points | Hiding a button or selecting a role in a URL is not access control. |
| Telemetry | Event ingestion, time-series storage, and signed window snapshots | Static arrays and seeded pseudo-random series are useful fixtures, not a live monitoring service. |
| Compliance | Versioned legal-source registry + OSCAL + control assessment evidence | Framework labels and `COMPLIANT` badges cannot establish applicability or effectiveness. |
| Cryptography | Separate key establishment, digital signatures, hashing, and storage retention | A signature does not provide WORM retention; a storage lock does not prove event truth. |
| Agent interoperability | EAIP v0.2 as a fictional, versioned draft profile | Do not imply that EAIP is an adopted external standard. |
| AI safety | Capability-bounded autonomy, independent evaluation, segmented containment, and human authorization | A generic “kill switch” or a single risk score is not a safety case. |
| Reporting | Dossiers generated only from closed windows and evidence manifests | Prevents fabricated, backfilled, or prematurely sealed periods. |

### 1.3 Current supervisory window status

At the repository snapshot, `GIEN-DOSSIER-2026-353` (18 December 09:00 UTC to 19 December 09:00 UTC) is present on `main` as a fictional, simulated report. The draft for `GIEN-DOSSIER-2026-354` describes the next window, 19 December 09:00 UTC to 20 December 09:00 UTC. At 19 December 20:43 UTC the latter window was still open. It must not be described as a completed 24-hour report before its close at 20 December 09:00 UTC.

The next dossier must be based on the actual close, source snapshots, repository state, workflow records, and any connected system evidence available at that time. A plausible value is not a measurement.

## 2. Scope, evidence labels, and operating assumptions

### 2.1 Classification rules

Use the following labels in the UI, APIs, exports, and reports:

| Label | Meaning | Example |
|---|---|---|
| `IMPLEMENTED` | Functionality exists in the identified code path. | React route exists; an API endpoint is defined. |
| `REPOSITORY-TESTED` | A test passed at an identified commit and test run. | A regression test verifies a schema rule. |
| `LIVE-VERIFIED` | A connected source returned current evidence, and the verifier independently checked it. | A fresh TPM quote and certificate chain validate against a versioned policy. |
| `SIMULATED` | Synthetic or deterministic fixture output. | A seeded G-SRI series or sample TEE density. |
| `PROPOSED` | Designed but not implemented or independently tested. | Production EAIP peer handshake. |
| `UNVERIFIED` | A claim is not supported by the evidence currently available. | S3 Object Lock activation not proven by a live read-back. |
| `STALE` | Evidence exceeded its declared freshness policy. | Attestation quote outside the allowed freshness window. |
| `CONFLICTED` | Two authoritative-looking sources disagree. | Monitoring register claims S3, while the implementation/runbook describes local-only persistence. |

A value without a provenance label must be treated as untrusted presentation data.

### 2.2 Fictional construct register

The following are design-time constructs, not external standards or legal authorities:

- GIEN governance mesh and its planetary or multiversal framing.
- Sentinel AI Governance Stack v2.4 and Omni-Sentinel versions.
- `S_sys`, G-SRI, C-SRI, CGR-I, CCR-I, G-SRI-VII, A-SRI, P-SRI, and `p(doom)`/`p(doom)_kernel`.
- EAIP and its proposed v0.2 message profile.
- Executive Cognitive Orchestrator, capability tiers CT-1 through CT-4, alert levels EL-1 through EL-4.
- SGR-028, CFE-1.0, GIEN-ZTAI-02, Ω-GAR, StaR-MoE, and related named constructs.
- Any fictional treaties, registries, colleges, voting rounds, domains, or readiness indexes.

These labels may be used for simulation, demonstrations, design reviews, and training. They must be visually and semantically separated from the names of actual laws, standards, authorities, and assessed evidence.

### 2.3 Real external baselines

Use primary-source versions and keep their scope separate from the fictional product model:

- **EU AI Act:** Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744; maintain a versioned legal applicability register and verify the consolidated text before every material release.
- **DORA:** Regulation (EU) 2022/2554, applicable from 17 January 2025, for in-scope financial entities and relevant ICT risk, incident, testing, and third-party risk processes.
- **GDPR:** Regulation (EU) 2016/679, applicable from 25 May 2018, where personal-data processing falls within scope.
- **NIS2:** Directive (EU) 2022/2555; transposition date was 17 October 2024 and national measures apply from 18 October 2024. Check the relevant Member State law and entity classification.
- **NIST AI RMF 1.0:** Govern, Map, Measure, and Manage functions; voluntary framework unless adopted by a governing contract, policy, or jurisdictional requirement.
- **NIST AI 600-1:** Generative AI profile, used as a supplementary risk-management reference.
- **ISO/IEC 42001:2023:** AI management system requirements; organizational management-system standard, not a software certification or a substitute for legal analysis.
- **OSCAL v1.2.3:** Current NIST OSCAL release reference at the time of this document. It is a patch release and does not add a new OSCAL model or itself certify compliance.
- **NIST FIPS 203/204/205 and NIST IR 8547:** PQC key-establishment, signature, and migration references.

## 3. Reference architecture

### 3.1 Logical architecture

```mermaid
flowchart TB
  subgraph U["Presentation and supervisory workspace"]
    EX["ExecutiveSummary"]
    RT["SystemicRiskTelemetry"]
    CM["ComplianceMatrixPage"]
    PA["PromptArchitect"]
    DS["Dossier Builder / Regulator Export"]
    UX["Role, layer, accessibility and disclosure controls"]
  end

  subgraph API["API and policy control plane"]
    BFF["API Gateway / BFF"]
    IAM["Workload + user identity / authorization"]
    PDP["Policy Decision Point (OPA/Rego)"]
    EAIP["EAIP Gateway (fictional profile)"]
    AUD["Audit event service"]
  end

  subgraph DOMAIN["Governance domain services"]
    INV["AI / agent / supplier inventory"]
    RISK["Risk aggregation and calibration"]
    SIM["Scenario and Monte Carlo engine"]
    CTRL["OSCAL control and assessment service"]
    PROMPT["Prompt registry and evaluation service"]
    ATTEST["TEE / TPM quote verifier"]
    ZK["ZK proof verification service"]
    REPORT["Dossier and cross-jurisdiction reporting"]
  end

  subgraph DATA["Evidence and event plane"]
    BUS["Event bus"]
    TS["Time-series store"]
    DB["Relational governance store"]
    OBJ["Immutable evidence object store"]
    REG["Versioned policy, legal and schema registry"]
    KMS["KMS / HSM / key status"]
  end

  subgraph INPUTS["Sources and external systems"]
    M["Model and agent runtimes"]
    INF["Kubernetes / cloud / CI-CD"]
    TPM["TPM / TEE attestation providers"]
    LOG["Application, security and audit events"]
    LAW["Official legal / standards sources"]
    VEND["ICT / AI third-party providers"]
  end

  M --> BUS
  INF --> BUS
  TPM --> ATTEST
  LOG --> BUS
  LAW --> REG
  VEND --> INV

  BUS --> TS
  BUS --> DB
  BUS --> AUD
  AUD --> OBJ
  KMS --> AUD
  INV --> RISK
  TS --> RISK
  CTRL --> PDP
  REG --> CTRL
  ATTEST --> PDP
  ZK --> CTRL
  PROMPT --> PDP
  EAIP --> PDP
  EAIP --> AUD
  RISK --> SIM
  SIM --> REPORT
  CTRL --> REPORT
  OBJ --> REPORT

  BFF --> IAM
  BFF --> PDP
  BFF --> INV
  BFF --> RISK
  BFF --> CTRL
  BFF --> PROMPT
  BFF --> REPORT
  U --> BFF
  UX --> U
```

**Design rule:** the UI consumes read models and submits governed commands. It does not make final authorization, calculate legal applicability, validate cryptographic evidence, or write authoritative audit records.

### 3.2 Service boundaries

| Service | Main responsibility | Authoritative output |
|---|---|---|
| Inventory service | AI systems, versions, agents, suppliers, tools, use cases, data categories, deployment locations, owners | Versioned system/agent inventory record |
| Identity and authorization | Human identity, workload identity, roles, scopes, delegated capabilities, revocation | Signed or otherwise integrity-protected authorization result |
| Policy decision point | Deny-by-default policy evaluation for action, subject, resource, tenant, context, and policy version | Decision record with obligations and policy digest |
| Telemetry ingestion | Normalize, validate, timestamp, deduplicate, and classify events | Immutable event envelope and ingestion outcome |
| Risk engine | Compute versioned risk measures and uncertainty from source-linked inputs | Risk snapshot plus model/version metadata |
| Scenario engine | Reproducible stress tests and sensitivity analysis | Run manifest, seed, scenario, outputs, limitations |
| OSCAL/control service | Catalog/profile mapping, SSP, assessment plans/results, POA&M, legal mapping references | Schema-validated OSCAL artifacts and assessment evidence |
| Attestation verifier | Verify quote signature, certificate chain, nonce, measurement log, PCR policy, and freshness | Attestation decision and measured evidence |
| Cryptographic evidence service | Canonicalize, hash, sign, sequence, store, re-read, and verify audit batches | Independently verifiable signed evidence receipt |
| ZK verifier | Verify narrow predicates and bind them to a circuit, public inputs, and source commitments | Proof verification receipt; not a legal-compliance verdict |
| Prompt governance | Register prompt templates, variables, policies, evaluation suites, approvals, and deployed versions | Prompt release record and evaluation report |
| EAIP gateway | Validate peer, envelope, capability, message type, safety context, replay state, and integrity | Peer session and per-message policy decision |
| Reporting service | Render audience-specific, closed-window dossiers and exports | Manifest-linked, watermarked export package |

### 3.3 Trust zones

Separate these zones and enforce boundaries:

1. **User plane:** browser and reporting views. Assume all browser state is mutable.
2. **API plane:** authenticated service requests; rate-limited; strict schema and object-level authorization.
3. **Policy plane:** policy bundles, decision logs, signing, release approvals. Policy updates require review and a versioned digest.
4. **Runtime plane:** AI models, agents, tools, plugins, and their sandboxes. No broad ambient network egress.
5. **Evidence plane:** append-only event ingestion, immutable object retention, cryptographic checkpoints, independent read-back and verification.
6. **Assurance plane:** model evaluations, red-team results, formal verification, ZK verification, OSCAL validation, and third-party review.
7. **Management plane:** break-glass authorization, emergency communications, key custody, and incident command. Keep available even when ordinary model and agent services are isolated.

## 4. Core data model and event contracts

### 4.1 Canonical identifiers

Use UUIDv7 or another reviewed collision-resistant identifier for mutable records. Use immutable, versioned identifiers for policies, schemas, models, and artifacts. Do not use display names as primary keys.

Minimum entity set:

- `AISystem`
- `ModelVersion`
- `AgentIdentity`
- `AgentCapability`
- `ToolRegistration`
- `DatasetLineage`
- `SupplierICTService`
- `Deployment`
- `RiskAssessment`
- `RiskSnapshot`
- `Control`
- `ControlAssessment`
- `LegalApplicability`
- `PolicyBundle`
- `PolicyDecision`
- `PromptTemplate`
- `PromptRelease`
- `AttestationObservation`
- `EvidenceArtifact`
- `ZKProofReceipt`
- `AuditBatch`
- `Incident`
- `SupervisoryWindow`
- `DossierManifest`

### 4.2 Minimum common envelope

All governance events should use a common envelope with a stable schema version and trace context:

```json
{
  "event_id": "0194f2c0-0000-7000-8000-000000000001",
  "event_type": "risk.snapshot.created",
  "schema_uri": "https://schemas.example.invalid/governance/risk-snapshot/1.0.0",
  "schema_digest": "sha384:<96-hex-character-digest>",
  "tenant_id": "tenant-placeholder",
  "subject_id": "urn:sentinel:agent:example",
  "resource_id": "urn:sentinel:system:example",
  "occurred_at": "2026-12-20T09:00:00Z",
  "observed_at": "2026-12-20T09:00:02Z",
  "trace_id": "0194f2c0-0000-7000-8000-000000000002",
  "source": {
    "system": "risk-engine",
    "component": "g-sri-aggregator",
    "version": "0.1.0"
  },
  "evidence_state": "SIMULATED",
  "payload_digest": "sha384:<digest>",
  "payload_ref": "urn:sentinel:evidence:EV-000001"
}
```

The example is synthetic. The `evidence_state` is mandatory. SHA-384 produces a 48-byte digest, represented as 96 hexadecimal characters; the placeholder above uses that encoding. Source time and collector time must be distinct to make clock skew and delayed ingestion visible.

### 4.3 Risk snapshot schema

```json
{
  "snapshot_id": "risk-snapshot-placeholder",
  "window_id": "2026-354",
  "index_id": "G-SRI",
  "index_definition_version": "g-sri/0.1.0",
  "value": 0.0,
  "unit": "normalized-score",
  "direction": "higher_is_worse",
  "threshold_set_id": "threshold-set/0.1.0",
  "band": "UNASSESSED",
  "uncertainty": {
    "method": "bootstrap-or-scenario-envelope",
    "lower": null,
    "upper": null,
    "confidence_level": null
  },
  "input_coverage": 0.0,
  "freshness": "UNKNOWN",
  "evidence_refs": [],
  "calculation_digest": "sha384:<digest>",
  "simulation": true
}
```

For `p(doom)`, label the field `SIMULATION_ONLY`; do not render it as a probability of real-world catastrophe or use it for a public forecast. A future empirical estimator would require a separately validated estimand, event definition, calibration dataset, uncertainty treatment, independent review, and explicit communication policy.

### 4.4 Evidence artifact manifest

Every assessment/export artifact needs:

- `artifact_id`, `artifact_type`, `schema_uri`, `schema_digest`
- issuer/producer identity and build provenance
- created, observed, assessed, and expiry/freshness timestamps
- system/model/prompt/policy versions
- source evidence references and source trust level
- canonicalization profile, digest algorithm, digest
- signature profile, signer key ID, signature bytes or external signature reference
- retention class, retention policy ID, retention evidence reference
- OSCAL control IDs and assessment references where applicable
- `simulation`, `synthetic`, or `fiction_note` flags
- export watermark state
- verification result and verifier version

No artifact should be called “sealed” based only on a formatted hexadecimal string.

## 5. Systemic-risk telemetry and risk modelling

### 5.1 Fictional GIEN index family

The platform may render the following as fictional, versioned indicators:

| Index | Intended conceptual coverage | Important boundary |
|---|---|---|
| `S_sys` | System-level contagion or fragility across dependency and compute graphs | Not a standard systemic-risk statistic until formally specified and empirically calibrated. |
| `G-SRI` | Composite governance/systemic-risk score over defined risk domains | Requires published weights, normalization, missing-data policy, uncertainty, and validation. |
| `C-SRI` | Cyber, compute, or cross-system propagation stress | Do not conflate with the external term “cyber risk” as a legal classification. |
| `CGR-I` | Governance/control effectiveness risk | Must not become a substitute for formal control assessment. |
| `CCR-I` | Coherence/coordination risk across actors or jurisdictions | A fictional construct; disclose methodology and limitations. |
| `G-SRI-VII` | Long-horizon or scenario projection | Keep projection visually separate from observed measurements. |
| `A-SRI` | Autonomous-agent risk | Must include capability, permission, and blast-radius variables. |
| `P-SRI` | Broad systemic impact index | Define the population and system boundary before interpreting values. |
| `p(doom)` | Narrative simulation output for extreme-loss scenarios | SIMULATION ONLY; not a forecast or measured probability. |
| `p(doom)_kernel` | Subcomponent of the simulated extreme-loss model | SIMULATION ONLY; no “kernel floor” claim without a validated model. |
| `Δ_drift` | Change in selected monitored behavior or model/agent state | Specify baseline, feature set, statistical test, and expected false alarms. |
| `Δ_OSCAL` | Difference between a selected compliance baseline and current control artifact set | A zero diff means no detected document delta, not compliance. |

### 5.2 Calculation governance

Every index definition must include:

1. The risk question and target population.
2. The unit of analysis and time horizon.
3. Input fields, source systems, data owner, and evidence state.
4. Missing-data and stale-source behavior.
5. Normalization, transformations, and weight governance.
6. Sensitivity to outliers and correlated inputs.
7. Uncertainty, calibration, and performance evaluation.
8. Model/version identifier, code digest, and reproducible run identifier.
9. Threshold rationale, approver, effective date, and rollback history.
10. Human interpretation guidance and forbidden interpretations.

Avoid opaque composite scores. Provide a decomposition view so an examiner can identify which inputs moved the score.

### 5.3 Threshold and risk-sensitivity UX

A sensitivity control is a **governed configuration editor**, not an arbitrary slider connected directly to an operational actuator.

Recommended interaction sequence:

1. Select the indicator, scope, model version, and evaluation window.
2. Show the current threshold set, unit, evidence source, and approval reference.
3. Let an authorized user edit a proposed threshold in a “draft” state.
4. Preview the impact on historical windows and labelled synthetic stress scenarios.
5. Display false-positive/false-negative trade-offs and coverage loss when data are missing.
6. Require rationale, ticket/reference, and named approver.
7. Require dual approval for thresholds that loosen a release or containment gate.
8. Publish a signed, versioned policy bundle through a controlled release.
9. Keep an audit trail and allow rollback to the last approved threshold set.

Use numeric input plus slider only as a convenience; keyboard entry, minimum/maximum bounds, units, and accessible text labels are mandatory. Never use color alone to communicate risk. Provide `UNKNOWN`, `STALE`, and `INSUFFICIENT EVIDENCE` states in addition to green/amber/red.

### 5.4 Monte Carlo and scenario simulation

The scenario engine should be a separate bounded service:

- Scenario library: model outage, tool misuse, agent overreach, policy drift, data poisoning, supply-chain compromise, correlated supplier outage, cyber incident, market contagion, jurisdictional restriction, and evidence-store unavailability.
- Parameters: distributions with named justification, dependency graph, correlation structure, event-rate assumptions, severity functions, recovery times, and control effectiveness.
- Reproducibility: store pseudo-random seed, engine version, container image digest, scenario package digest, input snapshot digest, and run configuration.
- Outputs: median, quantiles, confidence/credible intervals as methodologically appropriate, tail metrics, sensitivity ranking, and scenario-by-scenario traces.
- Controls: explicit model-risk review, boundary checks, input bounds, and a “not calibrated” label until benchmarked.
- Computation: asynchronous batch runs, resource ceilings, cancellation, retry policy, and deterministic replay for a fixed seed and input snapshot.
- Human review: risk owners approve assumptions and interpret outputs; the model cannot self-certify its own assumptions.

A 10,000-run fixture is a test load, not evidence of statistical validity. Do not present a simulated `p(doom)` output as a probability estimate without a defined outcome, sampling model, calibration evidence, and independent validation.

### 5.5 Frontier AI risk assessment matrix

Use a documented, context-specific rating scale. The illustrative likelihood/impact values below are **ordinal review prompts**, not empirically calibrated probabilities. Do not multiply them into a pseudo-precise risk score. Record inherent risk, control design, control operating evidence, residual risk, uncertainty, owner, and review date separately.

| Risk scenario | Key exposure / trigger | Leading indicators and evidence | Preventive and detective controls | Human response / acceptance boundary |
|---|---|---|---|---|
| Capability overreach | Agent exceeds its approved autonomy or action boundary | Unapproved tool calls, task fan-out, elevated privilege requests, policy-decision mismatch | Per-action capability, PDP check, runtime budget, sandbox, egress broker | Revoke capability, isolate affected runtime, require owner review; no automatic tier elevation |
| Prompt injection / instruction conflict | Untrusted document, tool output, or user content attempts to override higher-priority policy | Untrusted instruction provenance, tool call anomaly, secret/PII request | Input provenance labels, instruction hierarchy, tool schemas, output validation, adversarial regression | Hold the action, retain minimal evidence, review the affected prompt/data source |
| RAG poisoning / source integrity | Source tampering, compromised ingestion, stale or unauthorized content | Source version drift, unexplained corpus delta, access-control mismatch, citation inconsistency | Signed ingestion manifests, source allowlists, content hashing, retrieval ACLs, freshness policy | Quarantine source/index snapshot; rebuild from a verified corpus |
| Unsafe tool execution | Agent invokes a consequential action with inadequate authority | Action/resource mismatch, replay, unusual call sequence, failed approval | Least privilege, idempotency, confirmation for sensitive action, allowlisted broker, rate limits | Cancel queued action, revoke capability, reconcile external side effects |
| Model or behavior drift | Output or decision behavior departs from approved baseline | Drift statistics, refusal regression, performance/fairness degradation, unexplained output shifts | Evaluation suite, canary, version pinning, sampled human review, rollback | Freeze promotion; investigate data/model/configuration change |
| Multi-agent collusion or coordination failure | Agents coordinate beyond intended purpose or amplify a shared failure | Correlated tool use, common dependency path, synchronized anomalous action | Agent graph monitoring, message policy, quota isolation, independent action authorization | Segment the affected agents and dependencies; convene accountable human review |
| Systemic contagion / concentration | Shared provider, model, infrastructure, or control failure propagates across entities | Dependency centrality, correlated downtime, common vulnerability, correlated market stress | Supplier diversity, concentration limits, dependency graph, resilience tests, fallback | Activate continuity plan and sector coordination where legally authorized |
| Attestation or runtime compromise | Workload measurements do not satisfy approved reference policy | Stale quote, PCR mismatch, revoked certificate, event-log mismatch | Nonce-bound quote verification, reference policy, node quarantine, measured deployment | Quarantine node, preserve evidence, verify remediation before restoration |
| Key compromise / cryptographic downgrade | Signing or key-establishment profile is weakened or key custody fails | Unexpected key use, revoked key, algorithm mismatch, unapproved rotation | KMS/HSM custody, algorithm allowlist, crypto inventory, signed release of key metadata | Revoke key, halt affected evidence seal, re-issue trusted checkpoint after review |
| Evidence tampering / retention failure | Event deletion, mutation, reorder, retention misconfiguration | Chain gap, digest/signature mismatch, failed independent read-back, retention shortened | Append-only queue, signed checkpoints, independent store read-back, Object Lock verification | Stop seal/transmission; preserve last verified state; incident command |
| Privacy / unlawful processing | Personal data processed beyond purpose or without required safeguards | Data inventory mismatch, excessive fields, retention breach, rights request failure | Data minimization, purpose binding, access controls, DPIA, retention, transfer review | Stop or constrain processing; route to DPO/legal; assess notification duties |
| Third-party ICT failure | Supplier outage, compromise, concentration, or exit failure | SLA deterioration, repeated incidents, subcontractor changes | DORA-aligned third-party register, contract requirements, exit planning, resilience tests | Activate exit/continuity plans and applicable supervisory escalation |
| Evaluator gaming / misleading metrics | Model or agent optimizes proxy measures rather than the intended safety objective | Metric discontinuity, unexplained score improvement, benchmark contamination | Independent eval design, hidden holdout, evaluator rotation, qualitative review | Withdraw score, re-run independent evaluation, document limitations |
| Human oversight bypass | High-impact decision proceeds without a competent human | Missing approval, rubber-stamp patterns, unavailable escalation owner | Named role, separation of duties, approval evidence, appeal path | Hold the action until genuine human review is completed |

#### 5.5.1 Risk decision record

Every material risk decision must record:

- scenario and affected systems
- legal and operational context
- inherent risk rating and rationale
- control mapping and evidence references
- operating effectiveness and test date
- residual risk rating and uncertainty
- risk owner and accepting authority
- expiry/review date and trigger for re-assessment
- dissenting reviewer opinions and open POA&M items

## 6. Enterprise AI Agent Interoperability Protocol (EAIP)

### 6.1 Status and design scope

EAIP is a **fictional, proposed interoperability profile**, not an adopted public standard. The repository contains a draft envelope/handshake design; the profile requires versioned specification, independent threat review, inter-vendor interoperability tests, and a conformance suite before production use.

### 6.2 Protocol layers

| Layer | External reference basis | Proposed profile behavior |
|---|---|---|
| Transport | TLS 1.3 (RFC 8446), HTTP/2 or gRPC where useful | TLS-protected endpoints; mTLS for managed workload peers where operationally supported. |
| Workload identity | Issuer-controlled PKI or workload identity | Stable issuer-scoped identity; key binding and revocation. A DID string alone is not proof of identity. |
| Human/service authorization | OAuth 2.0 security BCP (RFC 9700); JWT access-token profile (RFC 9068); DPoP (RFC 9449) where appropriate | Short-lived, audience-restricted credentials; least privilege; do not put bearer tokens in URLs or message bodies. |
| Messaging | JSON; JSON Schema 2020-12; JCS RFC 8785 (informational) | Versioned message types, strict schemas, bounded size/depth, duplicate-member rejection, idempotency, and replay defenses. |
| Message integrity | HTTP Message Signatures (RFC 9421) or separately specified detached-signature profile | Exact canonical bytes, digest, signature profile, key ID, verification, key rotation, revocation, and replay window. |
| Policy | Local OPA/Rego or equivalent PDP | The receiver independently resolves a signed policy decision; the sender cannot self-assert authorization. |
| Evidence | OSCAL and independently protected evidence services | Message transcript digest, evidence references, signed policy decision, and retention record. |
| Telemetry | OpenTelemetry-compatible trace context | End-to-end trace IDs without credentials, private prompts, or excessive personal data in span attributes. |

The cited standards provide design input; they do not define EAIP or guarantee interoperability between implementations.

### 6.3 Message envelope

```json
{
  "protocol_version": "0.2",
  "type": "urn:eaip:message:task.submit:v1",
  "message_id": "0194f2c0-0000-7000-8000-000000000010",
  "idempotency_key": "tenant-x:case-y:analysis.read:v1",
  "issued_at": "2026-12-20T09:00:00Z",
  "expires_at": "2026-12-20T09:02:00Z",
  "trace_id": "0194f2c0-0000-7000-8000-000000000011",
  "sender": {
    "agent_id": "urn:eaip:agent:risk-reviewer",
    "key_id": "urn:keys:agent:risk-reviewer:2026-12"
  },
  "recipient": {
    "service_id": "urn:eaip:service:evidence-reader",
    "audience": "https://api.example.invalid/eaip"
  },
  "authorization": {
    "capability_ref": "urn:capability:case:read",
    "decision_ref": "urn:policy-decision:PD-placeholder"
  },
  "safety_context": {
    "capability_tier": "CT-1",
    "containment_profile": "analysis-readonly-v1"
  },
  "payload": {
    "schema_uri": "https://schemas.example.invalid/eaip/analysis-request/1.0.0",
    "content_type": "application/json",
    "data": {
      "case_ref": "urn:case:placeholder",
      "operation": "summarize-evidence"
    }
  },
  "integrity": {
    "canonicalization": "jcs-v1",
    "digest_alg": "SHA-384",
    "digest": "sha384:<digest>",
    "signature_profile": "eaip-detached-signature-v0.2-draft",
    "signature_alg": "ML-DSA-65",
    "key_id": "urn:keys:agent:risk-reviewer:2026-12",
    "signature": "<base64-signature-placeholder>"
  }
}
```

This is an illustrative schema instance. `ML-DSA-65` is a real standardized signature algorithm name, but the EAIP profile ID and the example message are fictional. The chosen signature algorithm must be compatible with the deployed cryptographic provider and independently reviewed.

### 6.4 Message types

Minimum required message types:

- `handshake.offer`
- `handshake.challenge`
- `handshake.proof`
- `handshake.decision`
- `task.submit`
- `task.accept`
- `task.progress`
- `task.result`
- `capability.request`
- `capability.revoke`
- `attestation.submit`
- `policy.decision`
- `evidence.reference`
- `incident.raise`
- `session.close`
- `error`

Every message type needs a versioned schema, authorization matrix, max body size, TTL rule, replay rule, idempotency rule, and privacy classification.

### 6.5 Five-step safety handshake

1. **Offer:** sender declares workload identity, software/model version, requested capabilities, message types, autonomy tier, and containment profile.
2. **Challenge:** receiver returns a fresh nonce, expiry, required evidence set, verifier identity, and measurement-policy reference.
3. **Proof:** sender provides proof-of-possession and evidence references. Receiver validates the issuer chain, revocation state, freshness, measurements, and relevant build provenance.
4. **Decision:** the PDP evaluates subject, action, resource, tenant, autonomy tier, policy version, context, and obligations. The decision is signed and persisted.
5. **Seal or deny:** a successful exchange establishes a narrowly scoped session. Any mismatch, expiry, missing evidence, replay, unsupported algorithm, or policy outage denies or suspends the capability and emits a minimally necessary audit event.

A successful handshake does not imply that a later task is authorized. Re-check the policy decision for every state-changing action and every retry.

### 6.6 Authentication, authorization, and replay protections

- Authenticate both the transport peer and the workload identity; do not trust a JSON `agent_id` by itself.
- Validate issuer, audience, expiry, not-before, key status, and token type.
- Use short-lived credentials and revocation propagation with explicit maximum status age.
- Keep secrets out of logs, prompts, payloads, query strings, and diagnostic traces.
- Define one canonical signed representation and exact signature bytes. Avoid signing an object whose serialization is ambiguous.
- Reject unknown protocol versions and message types.
- Use durable idempotency storage for state-changing requests. Same idempotency key + same body digest returns the prior result; same key + different digest is rejected.
- Use nonce/challenge and a replay cache. Do not rely on clock checks alone.
- Re-authorize queued work at execution time. Expired/revoked capability cancels the queued action.
- Do not claim exactly-once behavior across independent systems. Use idempotent handlers plus reconciliation.

### 6.7 Trust verification

**TEE/TPM:** validate quote signature, certificate chain, nonce, event log, selected PCR measurements, reference-value policy, revocation, verifier identity, and freshness. `PCR_MATCH` is a platform-local policy predicate, not a general TPM standard field. A valid quote proves a bounded measured-state claim, not that the workload is secure, aligned, or safe.

**Behavioral trust:** use monitored outcomes, rate/volume, tool invocation, data egress, policy denials, and drift. Calibrate alert thresholds and disclose false-positive and false-negative behavior. Reputation scores must not be treated as identity, authorization, or truth.

**ZK evidence:** bind each proof to a statement, public-input schema, source-data commitment, circuit digest, proving-system parameters, verifier implementation, verification key ID, and time window. A proof proves only the statement encoded by that circuit over those inputs. It does not prove source-data truth, lawful processing, safe behavior, or legal compliance.

### 6.8 Executive Cognitive Orchestrator roles

ECO is a fictional governance/operating model. It must not become a single AI principal with unbounded authority.

| Role | Accountabilities | Decision rights |
|---|---|---|
| ECO Director | Delegation model, autonomy-tier review, operational mandate, executive reporting | Approves proposals within delegated charter; cannot unilaterally authorize legally reserved or irreversible actions. |
| Policy Arbiter | Policy versioning, conflict analysis, exception register, signed policy releases | Signs policy releases under dual control. |
| Containment Warden | Isolation plan, capability revocation, recovery tests, emergency coordination | May initiate pre-authorized reversible containment; higher-impact actions require human principal approval. |
| Evidence Registrar | Evidence provenance, cryptographic ledger, retention/read-back, export integrity | Can seal or reject evidence bundles; cannot rewrite source evidence. |
| Audit Controller | Independent challenge, control testing, POA&M validation, sampling | Can record dissent and block an assurance conclusion pending evidence. |
| Human Escalation Steward | Paging, incident coordination, appeals and restoration | Ensures named human authority is available and decisions are attributable. |
| System Owner | Intended purpose, deployment context, business impact, residual risk | Accepts only risks within formally delegated limits. |
| Data Protection Officer / privacy lead | DPIA review, data subject rights, purpose limitation, transfer safeguards | Independent advice and escalation consistent with legal role. |

## 7. AGI/ASI safety, containment, and administration

### 7.1 Capability-tier model

CT-1 through CT-4 are fictional internal tiers. They are not EU AI Act risk classes or legal categories.

| Tier | Allowed capability | Minimum controls | Human authority |
|---|---|---|---|
| CT-1 | Read-only retrieval, summarization, low-impact analysis | Identity, source allowlist, output schema, audit, rate limit | Service owner |
| CT-2 | Bounded workflow execution with reversible side effects | CT-1 + action-specific token, approval for sensitive actions, egress broker, rollback | Domain owner |
| CT-3 | Multi-step agent planning or cross-system operation | CT-2 + sandbox, resource/fan-out ceilings, adversarial evaluation, canary, independent monitoring, containment rehearsal | Model/risk committee |
| CT-4 | High-consequence or broad autonomy proposal | CT-3 + independent safety case, formal review of critical invariants, segmented execution, external evaluation, board-level approval, frequent re-certification | Named human principal; dual control |

CT-4 should be treated as an exceptional authorization state, not an automatic capability grant.

### 7.2 Layered containment

- **Identity:** unique workload identity, short-lived credentials, key revocation, no shared admin accounts.
- **Policy:** deny by default; action/resource/tenant scoping; least privilege; policy checks at every tool boundary.
- **Runtime:** hardened sandbox, process/container isolation, resource ceilings, restricted file access, and tool-specific allowlists.
- **Network:** deny unrestricted outbound connectivity; broker approved destinations; monitor DNS, egress, and data volume.
- **Data:** classify inputs and outputs, constrain retention, redact sensitive values, block unauthorized bulk export.
- **Execution:** bounded step count, recursion/fan-out, concurrency, spend, token, latency, and wall-clock budgets.
- **Monitoring:** behavior, capability escalation, refusal changes, policy denials, unusual tool sequences, and dependency graph changes.
- **Interruptibility:** separate operator plane, tested pause/revoke/quarantine controls, and recovery runbooks.
- **Evidence:** preserve trigger, policy version, action, identity, state transition, containment action, and restoration authorization.
- **Human control:** irreversible and high-impact actions require explicit human authority; do not delegate final risk acceptance to the agent being governed.

### 7.3 Stop, isolate, recover

Design separate, testable operations:

1. Pause new jobs.
2. Revoke a workload's credentials and capability tokens.
3. Block affected tool routes or egress destinations.
4. Quarantine the specific runtime or tenant.
5. Preserve volatile evidence under privacy/security policy.
6. Shift monitoring and communications to an independent control plane.
7. Verify the affected environment is isolated.
8. Conduct root-cause analysis and evidence review.
9. Restore only from a known-good signed artifact, after human approval and policy re-evaluation.

A frontend “Emergency Stop” button that shows a toast is a simulation affordance; it is not operational containment. Never label it as a live system stop.

## 8. PQC cryptographic evidence and WORM audit pipeline

### 8.1 Algorithm roles

- **FIPS 203:** ML-KEM key-encapsulation mechanism for establishing shared secrets. It is not a digital signature algorithm.
- **FIPS 204:** ML-DSA digital signatures.
- **FIPS 205:** SLH-DSA stateless hash-based digital signatures.
- **Falcon/FN-DSA:** do not represent Falcon-1024 as one of final FIPS 203/204/205. Treat any use as a separately governed, versioned experimental or draft-profile choice until the standard and implementation status are verified.
- **NIST IR 8547:** use as post-quantum migration planning guidance; do not infer a universal cutover date for every system.

### 8.2 Evidence pipeline stages

```mermaid
flowchart LR
  E["Normalized governance event"] --> C["Canonicalize and schema-check"]
  C --> H["Digest payload and previous batch hash"]
  H --> S["Sign with approved key profile"]
  S --> P["Persist to durable append-only queue"]
  P --> W["Write to immutable object storage"]
  W --> R["Independent read-back of object + retention"]
  R --> V["Verify signature, chain, inclusion and retention"]
  V --> M["Publish signed checkpoint + evidence manifest"]
  M --> O["OSCAL assessment / dossier reference"]
```

### 8.3 Production acceptance criteria

A real production claim requires all of the following:

- Durable append-only event storage; no process-memory-only chain.
- Canonical JSON or another precisely defined representation.
- Monotonic sequence or versioned batch ordering.
- Digest and hash-chain verification.
- Signature key generated, held, rotated, and revoked through an approved KMS/HSM or equivalent custody mechanism.
- Public-key distribution and historical verification policy.
- Object storage configured with actual retention lock and legal-hold controls.
- A separate verifier identity reads the stored object back and verifies the returned retention metadata.
- Retention configuration and object version are part of the evidence record.
- Restore/recovery and key-compromise drills.
- Monitoring of missing batches, sequence gaps, stale checkpoints, rejected writes, failed read-backs, signature failures, and retention-policy drift.
- Independent test demonstrating mutation, deletion, reordering, key revocation, storage-policy changes, and recovery scenarios.

**Repository finding:** `pqc_worm_logger.py` currently describes a local JSON simulation with SHA-384 canonical batch digest and demo HMAC-SHA512 marking; the monitoring runbook explicitly says it does not write to S3, configure Object Lock, create a Merkle-DAG, or generate FIPS PQC signatures. A separate `governance_artifacts/kafka/pqc_worm_logger_v2.py` uses `ML-DSA-65` and an in-memory hash chain, while its `retention` object models S3 Object Lock metadata. The inspected v2 implementation does not itself persist to Kafka/S3 or independently read back a locked object. Passing in-memory signature/hash-chain tests is useful repository evidence, not proof of production WORM storage.

### 8.4 Merkle checkpoint model

Each leaf should bind `event_id`, schema digest, payload digest, sequence, timestamp, tenant, and previous batch checkpoint. A signed checkpoint should additionally bind:

- tree/hash algorithm and version
- tree size and sequence range
- root digest
- previous checkpoint digest
- signer identity and signature profile
- key ID and verification status at signing time
- object store URI, version ID, and retention status
- manifest digest and verifier result

An inclusion proof shows that a leaf is included in a tree under the stated assumptions. It does not prove the event is true or that retention is enforced. Use consistency proofs, independent witnesses, and read-back verification when append-only claims are material.

### 8.5 Zero-knowledge regulatory verification architecture

ZK proofs are optional supplemental evidence for narrowly scoped statements. They must not be used to conceal the underlying assessment method from an authorized assessor or to convert an unverified source into a trusted fact.

#### Proof lifecycle

1. **Statement registry:** register the exact claim to prove, its business meaning, owner, legal/control mapping, public-input schema, and prohibited interpretation.
2. **Source commitment:** capture the source-data identity, collection timestamp, provenance, transformation version, and commitment algorithm. A commitment does not validate the source.
3. **Circuit and build:** record circuit source digest, compiler/build digest, proving-system version, trusted-setup assumptions where relevant, and vulnerability review.
4. **Prover execution:** produce the proof from protected witness data in a controlled environment; minimize witness export and access.
5. **Independent verification:** verifier checks proof validity, public inputs, statement ID/version, circuit digest, verification-key ID, and freshness.
6. **Evidence receipt:** record verifier identity, verification time, result, public-input digest, source commitment, proof digest, and limitations.
7. **OSCAL linkage:** add the receipt as supplemental assessment evidence for a specific control/assessment objective; retain ordinary audit evidence and the ability for authorized assessors to inspect the source.

#### ZK proof receipt

```json
{
  "proof_receipt_id": "zk-receipt-placeholder",
  "statement_id": "statement:policy-version-approved/1.0.0",
  "statement_digest": "sha384:<digest>",
  "circuit_digest": "sha384:<digest>",
  "proving_system": "example-system/version-pinned",
  "verification_key_id": "urn:zk:vk:placeholder",
  "public_input_schema": "https://schemas.example.invalid/zk/public-input/1.0.0",
  "public_input_digest": "sha384:<digest>",
  "source_commitment": "sha384:<commitment>",
  "proof_digest": "sha384:<digest>",
  "verifier_id": "urn:verifier:independent-review",
  "verifier_version": "1.0.0",
  "verified_at": "2026-12-20T09:00:00Z",
  "result": "VERIFIED",
  "evidence_state": "SIMULATED",
  "limitations": [
    "Proof validates only the registered predicate over the committed inputs",
    "Source truth and legal applicability remain separately assessed"
  ]
}
```

#### ZK assurance controls

- No generic “ZK compliant” badge.
- A proof must identify its precise statement and version.
- Inputs must be validated independently and bound to source commitments.
- Circuit bugs, compiler assumptions, trusted setup, side channels, verifier bugs, and key management must be included in the threat model.
- Proving and verification failures are fail-closed for the protected claim.
- The verifier must not infer that a proof is legally admissible or that a regulator has accepted it.
- Retain non-ZK evidence as required for audit, appeals, incident response, and lawful supervisory access.

## 9. OSCAL and compliance engineering

### 9.1 OSCAL 1.2.3 workflow

Use the OSCAL model types that fit the lifecycle:

1. Catalog and Profile: control source and selected baseline.
2. Component Definition: service/system implementation and inherited/shared controls.
3. System Security Plan (SSP): system boundary, implementation statements, responsible roles, and evidence references.
4. Assessment Plan: procedures, sample selection, assessment scope, and expected evidence.
5. Assessment Results: objective, method, results, findings, and evidence references.
6. POA&M: weakness, risk, owner, milestones, due date, and closure evidence.
7. Control Mapping: crosswalk between frameworks where supported and governed.

CI checks should validate schema/metaschema, model version, internal references, required properties, duplicate IDs, links, provenance, source version, evidence freshness, and report-to-control traceability. Keep original framework requirements and the platform's interpretation side by side.

The OSCAL v1.2.3 patch release is a real NIST version reference; it does not automatically validate every project document, and OSCAL is not a certification.

### 9.2 Compliance crosswalk model

Each mapped obligation/control needs:

| Field | Purpose |
|---|---|
| `framework_id` / `source_uri` | Exact authoritative source and version |
| `jurisdiction` | Applicable country/region or international standard |
| `provision_id` | Article, section, clause, or control identifier |
| `applicability_rule` | Entity, system, role, activity, sector, territorial and date triggers |
| `control_id` | Internal technical/organizational control |
| `implementation_status` | Implemented, partial, missing, not applicable, or unknown |
| `assessment_method` | Interview, inspection, testing, observation, sampling |
| `evidence_ref` | Specific traceable artifact |
| `assessor` / `reviewer` | Competent accountable people |
| `assessed_at` / `expires_at` | Freshness and recurrence |
| `finding` / `POAM_ref` | Deficiency and remediation |
| `legal_review_ref` | Counsel or compliance interpretation where necessary |

Replace binary “COMPLIANT” badges with evidence-aware states such as `ASSESSED — NO FINDING`, `PARTIAL`, `GAP`, `NOT ASSESSED`, `NOT APPLICABLE (REASON)`, `STALE`, and `CONFLICTED`. Reserve legal conclusions for the accountable legal/compliance function.

### 9.3 Real framework alignment

| Framework | Relevant governance/engineering work | Product evidence |
|---|---|---|
| EU AI Act | Role and system classification; prohibited-practice assessment; high-risk applicability; risk management; data governance; technical documentation; logging; transparency; human oversight; accuracy, robustness and cybersecurity; post-market monitoring; incident handling | System register, classification rationale, risk files, technical documentation, logs, human oversight records, evaluation reports, provider/deployer role mapping |
| DORA | ICT governance, ICT risk management, resilience strategy, incident classification/reporting, testing, third-party ICT risk, contract register, exit strategies, TLPT where applicable, oversight of critical ICT providers | ICT asset/service inventory, incident records, test plans/results, provider register, contract clauses, concentration risk, remediation evidence |
| NIST AI RMF 1.0 | GOVERN, MAP, MEASURE, MANAGE across AI lifecycle | Policies, impact assessments, measurement plans/results, risk treatment and incident learning |
| NIST AI 600-1 | GenAI-specific risks: confabulation, information integrity, data privacy, harmful bias, cyber, intellectual property, human-AI configuration | GenAI risk profile, red-team results, RAG provenance tests, content and output controls |
| ISO/IEC 42001:2023 | AIMS scope, leadership, roles, objectives, risk/opportunity processes, operational control, evaluation, internal audit, management review, continual improvement | AIMS policy and objectives, risk treatment plans, internal audit, management reviews, corrective actions |
| GDPR | Lawfulness, purpose limitation, data minimization, accuracy, storage limitation, integrity/confidentiality, accountability, data subject rights, processor/transfer governance, DPIA where required | Processing register, lawful-basis assessment, DPIA, retention schedule, access log, rights workflow, processor contracts, transfer mechanism |
| NIS2 | National transposition and entity-specific cybersecurity duties, risk measures, incident handling, supply-chain security, business continuity, access control, training | Jurisdiction register, covered-entity assessment, incident and supply-chain records, risk-control evidence |

#### 9.3.1 Legal timeline management

The AI Act timeline must be implemented as data, not duplicated prose. Current primary-source baseline includes:

- General application from 2 August 2026.
- Specified Article 5 provisions identified in amended Article 113 apply from 2 December 2026.
- Article 50(2) transition for covered pre-existing synthetic-content systems: necessary steps by 2 December 2026.
- Annex III / Article 6(2) high-risk requirements in Chapter III Sections 1–3: 2 December 2027.
- Annex I / Article 6(1) high-risk requirements in Chapter III Sections 1–3: 2 August 2028.
- Separate outer date for qualifying public-authority high-risk systems: 2 August 2030.
- Separate 31 December 2030 transition for qualifying components of Annex X large-scale IT systems that were placed on the market or put into service before 2 August 2027.

These are not blanket dates for all systems. Applicability depends on provider/deployer role, product/system classification, intended purpose, market/service date, transitional provisions, and national context. A legal-source registry must preserve the amendment and consolidated-text lineage, not merely store dates.

### 9.4 International cooperation policy

For a multi-jurisdiction supervisory network, adopt a documented cooperation protocol with:

- Competent-authority and contact registry, legal basis, scope, and escalation route.
- Data classification and purpose-limited disclosure tiers.
- Data minimization and redaction before cross-border sharing.
- Local-law review for transfer, secrecy, banking, consumer, and national-security restrictions.
- Common incident taxonomy and severity mapping with each jurisdiction's statutory deadline stored independently.
- Evidence portability based on schemas, hashes, signatures, and verification instructions.
- Reciprocal auditor access or controlled enclave review where direct transfer is not permitted.
- Coordination for shared third-party ICT providers, concentration risk, and systemic dependencies.
- Secure disclosure and vulnerability coordination with remediation and non-retaliation channels.
- Dispute handling, correction rights, and provenance-preserving updates.
- No assertion that a fictional GIEN college, accord, or treaty creates legal authority.

### 9.4 DORA and EU AI Act obligation map

The following is an engineering crosswalk, not a legal opinion. Applicability, proportionality, competent authority, and national overlays must be assessed for each entity and system.

| Instrument / provisions | Engineering interpretation | Example evidence and platform behavior |
|---|---|---|
| DORA Arts. 5–6 | Management-body responsibility and ICT risk management framework | Approved ICT risk framework, role/authority records, ICT asset and dependency register, risk acceptance |
| DORA Arts. 7–10 | ICT systems, protection, prevention, detection, and anomaly detection | Secure configuration, vulnerability records, access policy, monitoring and incident evidence |
| DORA Arts. 11–16 | Response/recovery, backup, restoration, learning, communication, and simplified framework where applicable | BCP/DR plans, recovery tests, post-incident analysis, communications and proportionality rationale |
| DORA Arts. 17–23 | ICT-related incident management, classification, reporting and harmonized templates | Incident timeline, impact classification, reporting decision and submission record, root-cause and remediation evidence |
| DORA Arts. 24–27 | Digital operational resilience testing, including advanced testing where applicable | Test strategy, scope, independence, test results, remediation and closure evidence |
| DORA Arts. 28–30 | ICT third-party risk, register of information, key contractual provisions, and exit strategies | Supplier/ICT-service register, concentration assessment, contract clauses, subcontractor information, exit/transition test |
| AI Act Arts. 9–15 | High-risk AI risk management, data governance, technical documentation, record-keeping, transparency, human oversight, accuracy/robustness/cybersecurity, where applicable | System classification, risk file, data provenance, technical documentation, logs, instructions, human-oversight design, performance and cyber tests |
| AI Act Arts. 17, 26–27 | Quality management and deployer/provider obligations, including relevant deployment duties and fundamental-rights impact assessment where applicable | QMS procedures, instructions, oversight assignment, use records, FRIA where required |
| AI Act Arts. 50 and relevant GPAI provisions | Transparency duties and GPAI obligations, depending on actor/system | User notices, synthetic-content marking/detection controls, GPAI technical documentation and downstream information where applicable |
| NIST AI RMF Govern/Map/Measure/Manage | Organization-wide lifecycle risk management | Governance policy, context maps, evaluation methods, remediation and continuous monitoring |
| ISO/IEC 42001 | AI management system | AIMS scope, policy, roles, risk/impact assessment, objectives, operational control, internal audit, management review, corrective action |

## 10. Product UI/UX and dashboard contracts

### 10.1 ExecutiveSummary

Purpose: concise supervisory posture with direct traceability.

Required panels:

- Current reporting window, close time, source status, and simulation/production label.
- Overall posture with separate data-quality and evidence-confidence statuses.
- Top systemic risks with delta and trend.
- Unresolved material findings and risk acceptance records.
- Human decisions due, escalation ownership, and next review.
- Compliance changes and relevant legal timeline notices.
- Evidence freshness and missing-source warnings.

Each KPI click must open a drill-down to metric definition, source lineage, model version, uncertainty, thresholds, relevant incidents, control mappings, and evidence references.

### 10.2 SystemicRiskTelemetry / SystemicRiskVisualization

Use Recharts (if approved and installed) for standard time-series panels; use D3.js for dependency graphs, correlation matrices, and interactive causal topology. Keep the rendering accessible and reproducible.

Widget contract:

- index ID and definition version
- current value, delta, unit, direction
- evaluation window and source timestamps
- band plus rationale and approver
- data coverage and freshness
- confidence/uncertainty interval, if methodologically supported
- decomposition by domain/input
- scenario overlay with a distinct `SIMULATED` legend
- alert history and remediation state
- export with exact input snapshot digest

Never mix long-horizon simulation, daily observed operational evidence, and legal deadline indicators into one unlabeled chart.

### 10.3 DORARoadmapTimeline

Use a two-lane timeline:

- **Lane A — legal duties:** instrument, article, applicability conditions, effective/application date, source version, national overlay, legal reviewer.
- **Lane B — internal engineering:** milestone, owner, predecessor, acceptance test, evidence artifact, risk, forecast, and status.

Legal deadlines are immutable source facts until the law changes. Internal milestones are plan records, not statutory obligations. Display dependency and slippage without blending the lanes.

### 10.4 ComplianceMatrixPage

The current `gien-platform` route is `ComplianceMatrix` and the separate `gien-supervisory-brief` route is `Compliance`. Consolidate naming and data contracts.

Functions:
- filter by jurisdiction/framework/control domain/owner/risk/status/evidence freshness
- show applicability rationale separately from assessment status
- navigate from framework requirement to internal control to implementation to evidence
- show evidence freshness and assessor/reviewer
- compare source/control versions and display diffs
- create or link POA&M findings
- export selected OSCAL artifacts with schemas, version, provenance, and watermark
- prohibit export wording that implies regulatory approval or certification without the relevant authority's evidence

### 10.5 GovernancePolicySimulator

The simulator must distinguish a hypothetical policy run from a deployment:

- inputs and assumptions are versioned
- baseline is immutable and identified
- proposed policy is diffed against baseline
- evaluation includes normal, edge, adversarial, degraded, and fail-open/fail-closed cases
- outputs include policy decision, violated invariants, affected systems, and evidence references
- no real deployment occurs in preview mode
- promotion requires test evidence, reviewer approval, signed policy artifact, and a separate deployment workflow

### 10.6 RAGHealthMonitor and RAGDataAudit

Metrics to include:
- source freshness, index build version, corpus coverage, ingestion failure rate
- citation precision/recall sampled with a documented method
- retrieval latency and top-k distribution
- chunk lineage, source access control, stale source detection
- prompt-injection/untrusted-document controls
- PII and sensitive-data scans with declared limitations
- retrieval and generation regression suite version
- human reviewer corrections and appeal outcomes

A regular-expression scan alone must not be described as a validated safety or privacy assessment.

### 10.7 PromptArchitect

Target workflow:

1. Select a governed template from a versioned registry.
2. Declare audience, task, data classification, model, tool permissions, and source policy.
3. Bind typed variables with schema validation and length/range constraints.
4. Run prompt policy checks: secret exposure, PII requests, untrusted instruction handling, output schema, unsupported certainty, citations, policy conflicts, jailbreak indicators.
5. Run deterministic tests and model-based evaluations, with test data separation and reviewer sampling.
6. Compare prompt versions, test results, model behavior, and policy impact.
7. Require approval for sensitive/system prompts.
8. Publish a signed prompt release record and record runtime prompt digest.
9. Monitor in production for policy regression, drift, refusal quality, and citation behavior.
10. Roll back to a known-good approved release if a gate fails.

The current small React PromptArchitect pages are authoring/playground components. They do not prove an actual OPA evaluation, persistent registry, model evaluation service, or governed runtime deployment.

### 10.7.1 Component interaction and state flow

```mermaid
flowchart LR
  API["Typed API / snapshot service"] --> ES["ExecutiveSummary"]
  API --> SR["SystemicRiskTelemetry"]
  API --> CM["ComplianceMatrixPage"]
  API --> PA["PromptArchitect"]
  ES -->|"drill-down to metric"| SR
  SR -->|"control mapping / threshold source"| CM
  CM -->|"control requirements / policy references"| PA
  PA -->|"prompt release + evaluation evidence"| CM
  SR -->|"alert and evidence refs"| ES
  CM -->|"assessment and POA&M status"| ES
  ES -->|"pinned window + selection"| DE["Dossier Builder"]
  SR --> DE
  CM --> DE
  PA --> DE
  DE --> EV["Signed manifest / evidence verification"]
```

Expected interaction contract:

- ExecutiveSummary consumes a single pinned `SupervisoryWindow` view model and links to the exact source snapshots.
- SystemicRiskTelemetry consumes risk snapshots, metric definitions, uncertainty, threshold history, and alert events; it does not calculate authoritative risk from chart points.
- ComplianceMatrixPage consumes applicability decisions, control mapping, assessment result, freshness, and POA&M references.
- PromptArchitect consumes prompt templates, variables, policy/evaluation results, and release history. It can propose a release but cannot publish it without authorization.
- Dossier Builder resolves all selected references to a single closed window and manifest before rendering. It does not recompute or fabricate values during PDF/Markdown export.

### 10.8 Risk-sensitivity and incident interaction

- Use textual risk state and icons, never color alone.
- Provide accessible keyboard controls and visible focus.
- Make the selected period/time zone explicit.
- Provide uncertainty and stale-data warnings beside the headline value.
- Use a separate confirmation step for threshold changes and emergency drills.
- Do not auto-dismiss critical incident context.
- Avoid animation that implies a live feed when the source is static.
- Provide a “data as of” timestamp and connection status for every live panel.
- Allow users to pause updates and compare a pinned snapshot to a live stream.
- Provide downloadable, source-linked data; never export a UI-only badge as audit evidence.

## 11. Realtime dashboards and performance architecture

### 11.1 WebSocket event contract

Use WebSocket for bidirectional control/streaming only where required. For read-mostly feeds, Server-Sent Events may be operationally simpler. The client should subscribe to named topics and receive snapshots plus sequenced deltas.

Each message includes:
- stream ID, sequence number, event ID, event type
- event timestamp and server timestamp
- schema URI/version
- snapshot ID or base version
- payload digest and source state

Client handling:
- reconnect with bounded exponential backoff and jitter
- heartbeat and connection-state indicator
- sequence gap detection
- request a fresh snapshot after a gap or stale resume token
- deduplicate by event ID
- cap in-memory history and use virtualized tables
- unsubscribe on unmount and handle stale subscriptions
- never treat a connected socket as proof that data are correct or current
Security:
- authenticate at connection time using a secure established session; never put bearer tokens in a query string
- authorize each subscription by tenant and resource
- limit message size, rate, concurrent subscriptions, and idle time
- validate every payload against a schema
- protect against replay, cross-tenant leakage, and untrusted client input
- do not expose raw secrets, prompts, private data, or sensitive measurements to broad dashboard topics

### 11.2 D3.js and Recharts allocation

- Recharts: standard time-series, bands, histograms, percentiles, and comparison panels.
- D3.js: dependency graph, causal graph, topology, dense heatmap, custom interactive node layout.
- Hand-authored SVG: small fixed gauges and sparklines where this keeps bundle cost low and output deterministic.
- Avoid chart-library duplication across two frontends. Use one supported charting contract and a single design system.
- Keep all chart summaries accessible to screen readers and offer a tabular alternative.

### 11.2.1 Accessibility and responsive interaction baseline

Target WCAG 2.2 AA as the engineering objective unless a stricter applicable requirement governs:

- Use semantic landmarks, headings, tables, labels, and accessible names.
- Ensure all actions work by keyboard and show visible focus.
- Provide text labels and patterns in addition to color.
- Support zoom/reflow and avoid horizontal scrolling for core decisions at common mobile widths; use a clear table-scroll container for dense evidence matrices.
- Use reduced-motion preferences and avoid flashing or continuously moving alerts.
- Provide accessible summaries and table alternatives for charts and graph visualizations.
- Announce connection loss, stale data, and critical status changes through a suitable live region without flooding screen readers.
- Preserve focus in dialogs and restore it to the initiating control on close.
- Use plain language in executive mode while retaining technical identifiers and evidence references for engineering/cryptographic layers.
- Provide a consistent legend for `SIMULATED`, `LIVE-VERIFIED`, `STALE`, `UNVERIFIED`, and `NOT ASSESSED`.

### 11.3 Service objectives

Set production SLOs from measured workload and impact, not from fictional dossier values. Define:
- end-to-end event freshness
- API latency by route and percentile
- WebSocket reconnect and message-gap rate
- dashboard render latency for target dataset sizes
- evidence-write success and read-back verification rate
- risk-engine computation latency and queue age
- OSCAL validation duration and failure rate
- alert delivery and acknowledgement latency
- recovery time and recovery point objectives

Every SLO must have an owner, measurement implementation, exclusion policy, and error-budget response.

## 12. Continuous monitoring and alerting task register

### 12.1 Status qualification

The repository contains:
- `OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md` (task register), which is a fictional-simulation register and contains stale entries on `main`;
- `OMNI_SENTINEL_MONITORING_ALERTING_RUNBOOK.md`, which provides more recent operational clarifications for some loops;
- `omni_sentinel_24h_monitor.py`, `scripts/scp_monitor.py`, `telemetry/gsri_monitor.py`, and policy artifacts;
- synthetic fixture values in the React applications and dossier documents.

The frequencies below are **documented design/scheduling frequencies**, not proof that each process is running. The Class B values are simulation placeholders. The monitoring register's B-03 description on `main` still claims a live S3/Merkle-DAG pipeline, while the runbook states that the current `pqc_worm_logger.py` is local-only. Treat that mismatch as `CONFLICTED` until its documentation correction is merged and independently verified.

### 12.2 Class A — repository, delivery, and platform loops

| ID | Purpose | Documented frequency | Telemetry/evidence | Expected action and remediation |
|---|---|---|---|---|
| A-01 | Produce the daily 24-hour supervisory dossier | Daily; window closes 09:00 UTC. Register records scheduled dispatcher at 09:00 UTC; detector at 09:15; late allowance and safety net must be handled under the runbook. | Main-branch files, commit timestamps, prior sealed baseline, work-package ledger | Do not seal before 09:00 UTC. Check a matching file and commit/merge time. If missing, allow the safety-net workflow; repair only missing delivery legs. |
| A-02 | Safety-net and cross-channel delivery verification | Daily at 11:00 UTC, one-time chain link | GitHub main, PR state, Drive/Notion references where connected, durable project knowledge | Confirm next scheduled safety-net task and active task count. Never revive a terminal completed one-time task; create/repurpose the next valid slot. Report channel status separately. |
| A-03 | CI trust gates and PR quality | Every push and PR | GitHub Actions workflow/job/check results and commit SHA | A red required check blocks promotion. Classify startup, workflow parse/validation, job execution, and test failures separately. Fix the exact failure; do not infer one from a sibling workflow. |
| A-04 | Pre-commit and policy-engine bootstrap | Each commit attempt and CI run | Hook exit codes, OPA version, package source, checksum, policy test logs | Pin OPA and verify its checksum. A failing hook blocks the commit. |
| A-05 | Deployment health | Every PR preview and main merge | Build/deploy result, logs, artifact digest, environment identity, export watermark test | Fail preview on missing required watermark or artifact metadata. A production deploy failure is escalated and cannot be bypassed silently. |
| A-06 | Branch hygiene and duplicate guard | Each work package | Open PRs, branch/base/head SHA, changed files, commit timestamps, dossier window | Check for stale/racing branches, duplicate dossiers, backdated evidence, invalid roots. Rebase or close through governed PR workflow; do not merge duplicates. |
| A-07 | Knowledge-baseline synchronization | Each accepted delivery / work package turn | Knowledge entries, unique anchors, PR and merge references | Update the durable reference after a delivery is accepted; verify that unique anchor appears exactly once. |

A-01/A-02 descriptions include scheduled-task identifiers and prior operational observations. They must be revalidated against the actual task scheduler before being described as “active.” A written schedule is not an execution log.

### 12.3 Class B — simulated supervisory loops

| ID | Purpose | Documented frequency | Telemetry sources / evidence | Alert and remediation behavior |
|---|---|---|---|---|
| B-01 | Maintain the fictional systemic-risk index family (`S_sys`, G-SRI, C-SRI, CGR-I, CCR-I, G-SRI-VII, A-SRI, P-SRI, `p(doom)`, `p(doom)_kernel`, `Δ_drift`, `Δ_OSCAL`) | Continuous sampling; 24-hour window sealed at 09:00 UTC | Index inputs, source freshness, calculation version, simulation flag, evidence references | One-window adverse movement: record/warn; repeated adverse movement: risk-owner review and vote/release hold in the simulation. `p(doom)` stays simulation-only. |
| B-02 | Check TEE/RTEE/TPM/vTPM attestation coherence | Continuous collection; roll up each window | Quote, nonce, signature chain, event log, selected PCRs, measurement policy, freshness, verifier identity | Stale or invalid quote / PCR policy mismatch: quarantine affected node, retain evidence, verify reference values, remediate and obtain fresh challenge-bound quote. Repository-runner synthetic PCR values are not physical attestation. |
| B-03 | Verify logger integrity and claimed S3 Object Lock retention | Per batch append; hourly verification sweep and 09:00 UTC seal are documented targets | Canonical event payload, sequence, digest, signature, public key ID, batch chain; for production: S3 bucket/object/version, retention mode/date, independent read-back result | Local simulator: preserve JSON and report local digest/HMAC status only. Production: mismatch or missing retention evidence must stop sealing/transmission, preserve last verified checkpoint, independently read back object/version/retention, validate signatures and page incident response. |
| B-04 | Monitor zkML proof pipeline health and liveness | Continuous; roll up each window | Proof count, verify outcomes, verifier version, p99 latency, liveness probes, circuit and key versions, privacy review | Below the approved proof-quality floor or latency SLO: hold affected workflow and rollback faulty stage. Liveness loss: stop protected promotion until restored. Threshold values in old dossier examples are simulated. |
| B-05 | Verify digital-twin deterministic replay (Panels 13–15) | Each reporting window; Sunday light-cycle re-verification | Replay manifest, deterministic seed, scenario version, expected/actual output digest, per-panel assertions | Non-identical replay freezes the corresponding release gate, preserves the diff, and requires one full passing replay cycle before re-enable. |
| B-06 | Monitor supervisory-agent drift and containment readiness | Continuous; window rollup and scheduled drill | Agent behavior/drift baseline, actions, tool calls, policy denials, egress, stop/pause test record | Drift or failed containment test: restrict capability, quarantine as necessary, preserve event history, require re-evaluation and human restoration authorization. UI-only emergency-stop is not a control. |
| B-07 | Detect OSCAL and OPA policy drift | Per window and every PR touching policy | OSCAL schema/model version, profiles/SSP/assessment results/POA&M diffs, OPA version, test bundle, decision coverage | Unapproved change or policy test failure blocks policy release. Validate references and evidence, not only JSON schema. |
| B-08 | Track ZTAI-02 / vulnerability remediation | Per window plus vulnerability/patch events | Findings, severity, exposure, owner, SLA, ticket, fix version, independent retest | Overdue high-risk finding holds the affected gate; failed retest leaves finding open. Fictional closure percentages are placeholders. |
| B-09 | Check GitOps zero-trust deployment posture | Continuous reconciliation; window rollup | Desired state, actual state, reconciliation logs, drift events, signed commit/artifact digest | Revert or quarantine unauthorized drift; repeated drift escalates. Verify source of change and prove rollback. |
| B-10 | Compute long-horizon Ω-GAR composites and escalation state | Per reporting window; long-horizon review separately governed | Inputs from B-01 to B-09, composite version, thresholds, missingness and confidence | Escalation must cite input evidence and the mapped real obligation where applicable. Long-horizon synthetic state is not daily operational fact. |
| B-11 | Ensure evidence freshness at dossier seal | Every 09:00 UTC seal | Evidence timestamps, validity/expiry, signer status, verifier identity, source link, watermark and artifact manifest | Stale/expired/missing critical evidence prevents a positive assurance statement. Re-collect and re-seal; record the stale interval. |

### 12.4 Production monitoring requirements

For each loop, store:
- `monitor_id`, version, owner, escalation contact
- intended interval/cron and actual run timestamps
- heartbeat and last-success timestamp
- input source IDs and freshness policy
- expected output schema and result digest
- last alert, acknowledgement, remediation, and closure evidence
- suppression/maintenance window and approver
- evidence state (`LIVE-VERIFIED`, `SIMULATED`, `STALE`, etc.)

Never use a single “healthy” dashboard card to conceal a monitor that did not run.

### 12.5 Alert lifecycle

1. Detect and validate source event.
2. Deduplicate and correlate related alerts.
3. Classify severity using a versioned and reviewed policy.
4. Attach source evidence and the relevant model/policy version.
5. Route to the responsible human owner.
6. Acknowledge and record decision rationale.
7. Execute pre-authorized response only within delegated scope.
8. Preserve evidence and incident timeline.
9. Verify remediation independently.
10. Close or downgrade with human sign-off and record residual risk.

### 12.6 Monitoring acceptance criteria

- No monitor can report green if its source is stale, unavailable, or synthetic without an explicit simulation label.
- Monitor schedule, deployed implementation, and run history are three distinct fields.
- Missing heartbeats produce an alert.
- A monitor can be paused only through a recorded maintenance authorization.
- Failed verification cannot be auto-cleared solely by the same component that emitted the original result.
- B-03 production status remains `UNVERIFIED` until the storage adapter, Object Lock configuration, read-back verifier, and integration tests exist and pass.

## 13. Daily regulator-ready supervisory dossier standard

### 13.1 Dossier construction rule

A daily dossier covers a **closed** 24-hour evaluation window, normally 09:00 UTC to 09:00 UTC. It is generated from a pinned set of source snapshots and includes an evidence manifest. It must not claim observations from an unclosed window.

Audience profiles:
- **Executive:** key posture, decisions, residual risk, required action.
- **Regulator/supervisory authority:** applicability, control effectiveness, findings, incidents, data provenance, evidence limitations.
- **Engineering:** telemetry, deployment, runtime, attestation, policy, SLO, vulnerability, and CI evidence.
- **Cryptographic/evidence:** canonicalization, hashes, signatures, key status, storage retention, read-back, chain continuity.
- **Educational/research:** explanatory methods, assumptions, limitations, and simulated scenarios.

### 13.2 Required dossier metadata

- dossier ID and work package
- reporting window start/end in UTC
- generation timestamp and generator version
- source repository commit SHA
- source snapshot IDs, schema versions, and content digests
- audience and disclosure layer
- classification and export watermark
- simulation / real-evidence declaration
- assessor, reviewer, approving owner
- evidence manifest and verification result
- known limitations and excluded sources
- correction/corrigendum relationship to prior issue

### 13.3 Daily dossier template

```markdown
<title>Sentinel / Omni-Sentinel Daily Supervisory Dossier — YYYY-MM-DD</title>

<abstract>
**Dossier ID:** GIEN-DOSSIER-YYYY-NNN
**Evaluation window:** YYYY-MM-DD 09:00 UTC → YYYY-MM-DD 09:00 UTC
**Generation time:** YYYY-MM-DDTHH:MM:SSZ
**Repository commit:** <40-character SHA>
**Audience:** <Executive | Supervisory | Engineering | Cryptographic>
**Evidence state:** <LIVE-VERIFIED | SIMULATED | MIXED | UNVERIFIED>
**Classification:** <UNCLASSIFIED | RESTRICTED | CONFIDENTIAL>
**Watermark:** FICTIONAL / SIMULATION where GIEN values are used

Executive summary of posture, material changes, unresolved evidence gaps,
incidents, regulatory applicability changes, and decisions required.
</abstract>

<content>

## 1. Executive supervisory summary
- Overall status and basis:
- Top findings:
- Decision requests:
- Residual risk and uncertainty:
- Evidence limitations:

## 2. Reporting window and source manifest
| Source | Version / SHA | Observed time | Evidence state | Verification |
|---|---|---|---|---|

## 3. System and agent inventory changes
- Added/removed systems:
- Model/prompt/policy releases:
- Suppliers and data processing changes:
- Tier/autonomy changes:

## 4. Systemic-risk telemetry
| Index | Value | Delta | Unit | Band | Freshness | Evidence ref | Simulation? |
|---|---:|---:|---|---|---|---|---|

Include definitions, input coverage, uncertainty, threshold version, and limitations.

## 5. Runtime, deployment and operational resilience
- Availability / latency / error budget:
- CI and deployment:
- GitOps drift:
- Backup / recovery:
- Material changes and rollbacks:

## 6. Zero-trust and attestation
- TEE/TPM quote evidence:
- PCR policy/version:
- Key and signer status:
- Stale/missing/invalid observations:
- Quarantines and restoration approvals:

## 7. Cryptographic evidence and WORM retention
- Batch ranges and sequence continuity:
- Digest/signature profiles:
- Key IDs and status:
- Storage bucket/object version:
- Object Lock mode and retain-until:
- Independent read-back and verification:
- Limitations / unverified claims:

## 8. Compliance and legal applicability
- Legal source version and dates reviewed:
- EU AI Act system-level applicability:
- DORA ICT scope and incident/control mapping:
- GDPR processing/DPIA/transfer changes:
- NIS2 jurisdiction/coverage review:
- NIST AI RMF / ISO 42001 evidence status:
- OSCAL validation and POA&M changes:

## 9. Prompt, model and RAG governance
- Prompt release digests:
- Evaluation suite and results:
- RAG source/citation quality:
- Policy failures and remediation:
- Human review and approvals:

## 10. Scenario, stress and formal assurance
- Scenario IDs and versions:
- Reproducibility seeds and input snapshots:
- Invariant checks:
- ZK proof statement/version/verifier:
- Simulation-only outputs and limitations:

## 11. Incidents, alerts and remediation
| Incident | Severity | Trigger | Evidence | Owner | Action | Status |
|---|---|---|---|---|---|---|

## 12. Monitoring loop execution
| Monitor | Expected schedule | Actual run | Outcome | Data quality | Evidence ref |
|---|---|---|---|---|---|

## 13. Decisions, exceptions and POA&M
- Decision:
- Decision owner:
- Scope:
- Evidence considered:
- Expiry/review date:
- Residual risk:
- Exception and compensating controls:

## 14. Forward plan and next reporting window
- Changes due:
- Tests/drills due:
- Evidence expected:
- Legal-source watch:
- Next window close:

## 15. Assurance and sign-off
- Data owner:
- Control owner:
- Independent reviewer:
- Legal/compliance reviewer:
- Cryptographic verifier:
- Approving human authority:
- Signed manifest reference:

</content>
```

### 13.4 Synthetic example (not a current daily report)

The following example demonstrates presentation only. Every number is synthetic and must not be copied into an actual daily report.

<title>Sentinel / Omni-Sentinel Daily Supervisory Dossier — Synthetic Example</title>

<abstract>

**Dossier ID:** `SYNTHETIC-DEMO-001`  
**Evaluation window:** `2026-12-18T09:00:00Z` → `2026-12-19T09:00:00Z`  
**Evidence state:** `SIMULATED`  
**Classification:** `UNCLASSIFIED — TRAINING EXAMPLE`  
**Watermark:** `FICTIONAL / SIMULATION — NOT OPERATIONAL EVIDENCE`

This synthetic demonstration illustrates a complete report structure and evidence-aware status language. It does not describe the current operational state of the repository or a real system.

</abstract>

<content>

### 1. Executive supervisory summary

Synthetic overall posture: `AMBER — SIMULATED`. One policy-evidence source is marked stale; no statement of real regulatory compliance is made. The release is shown as `HOLD` pending evidence refresh and an independently reviewed re-assessment.

### 2. Systemic-risk telemetry

| Fictional metric | Synthetic value | Synthetic delta | Evidence state | Interpretation |
|---|---:|---:|---|---|
| `S_sys` | 0.18 | +0.01 | SIMULATED | Illustrative stress score; not an observed measure. |
| G-SRI | 24.7 | +0.3 | SIMULATED | Fictional composite; domain decomposition required. |
| C-SRI | 0.31 | +0.02 | SIMULATED | Scenario-level cyber/compute stress placeholder. |
| `p(doom)` | 0.05% | held | SIMULATED | Not a forecast or estimate of real-world existential risk. |
| `Δ_drift` | 0.03σ | +0.01σ | SIMULATED | Synthetic drift output; method not calibrated. |
| `Δ_OSCAL` | 1 | +1 | SIMULATED | A document diff exists; it does not by itself mean non-compliance. |

### 3. Attestation and cryptographic evidence

- TEE/TPM status: `NOT LIVE-VERIFIED`.
- PCR_MATCH: `SIMULATED FIXTURE`.
- PQC signature: `SYNTHETIC TEST ARTIFACT`.
- S3 Object Lock: `UNVERIFIED`.
- Independent read-back: `NOT PERFORMED`.
- Merkle chain: `DEMO ONLY`.

The correct conclusion is **“cryptographic production evidence not established”**, not “WORM pipeline healthy.”

### 4. Compliance and OSCAL

- OSCAL schema validation: `PASS — TEST FIXTURE`.
- System applicability: `NOT ASSESSED`.
- DORA mapping: `PROPOSED`.
- GDPR DPIA: `NOT PROVIDED`.
- EU AI Act role/classification: `PENDING LEGAL REVIEW`.
- ISO/IEC 42001 AIMS evidence: `NOT ASSESSED`.

### 5. Alerts and action items

| Synthetic alert | Severity | Action | Owner | Close condition |
|---|---|---|---|---|
| Attestation quote stale | AMBER | Obtain fresh quote, validate nonce/signature/measurement policy | Platform security | Independent verifier accepts fresh evidence |
| Object Lock not verifiable | RED | Hold evidence seal and inspect actual bucket/object retention settings | Evidence registrar | Independent read-back confirms retention |
| Legal applicability missing | AMBER | Complete system-specific role and scope analysis | Legal/compliance | Signed applicability decision stored |

### 6. Supervisory conclusion

This demonstration is suitable only for training and UI testing. It is not a legal filing, production status report, or operational assurance statement. No risk acceptance is implied.

</content>

### 13.5 Release rules

- A window may be sealed only after its end time.
- The dossier source manifest must pin repository commit and input snapshot hashes.
- All material claims need an evidence reference or an explicit `SIMULATED`, `UNVERIFIED`, `STALE`, or `NOT ASSESSED` label.
- If evidence is corrected after issue, publish a versioned corrigendum; do not silently rewrite an issued report.
- A root string, signature block, or “verified” badge must not be fabricated for illustrative examples.
- Every export contains a visible and machine-readable simulation watermark where applicable.
- External Drive/Notion transmission is marked `UNVERIFIED` until the actual uploaded artifact and destination are read back and checked.

## 14. Roadmap, work packages, and release gates (2026–2035)

### 14.1 Delivery phases

| Period | Engineering focus | Core deliverables | Exit criteria |
|---|---|---|---|
| Q4 2026 | Establish a truthful baseline and remove evidence contradictions | Single app/service inventory; state labels; monitor register/runbook reconciliation; source manifest; legal-source registry | Static claims corrected; fixture and live states are distinct; current branch tests pass; no premature dossier seals |
| 2027 H1 | Control-plane foundation | AuthN/AuthZ, OPA service, inventory API, event schema registry, audit event service, policy release workflow | Service-to-service auth tests; deny-by-default tests; policy version pinned; audit event traceable end-to-end |
| 2027 H2 | Operational telemetry and resilience | Ingestion pipeline, time-series storage, WebSocket/SSE, alert lifecycle, monitoring SLOs, OSCAL 1.2.3 validation | Replayable ingest; freshness/gap alerts; system-specific evidence; resilience and recovery tests |
| 2028 H1 | EAIP pilot and prompt governance | EAIP peer gateway, handshake conformance suite, prompt registry, PromptArchitect release controls | Two independent implementations pass positive/negative protocol cases; least-privilege and replay tests pass |
| 2028 H2 | Assurance integration | ZK proof pilot, independent verifier, TEE/TPM integration, formal invariant testing | Proof limitations documented; attestation verification independent; no production claim based on mock fixtures |
| 2029 | Financial-sector systemic-risk pilot | Contagion graph, stress-testing, DORA ICT risk/incident/third-party evidence, supplier concentration dashboard | Calibrated sector-specific methodology reviewed; test evidence and independent model review |
| 2030 | PQC and cross-jurisdiction readiness | Cryptographic inventory, migration waves, KMS/HSM integration, signed cross-border evidence packages | Key migration plan tested; algorithms and channels supported by actual deployed stacks; legal transfer controls reviewed |
| 2031–2032 | Federated supervision | Multi-tenant/federated data exchange, delegated verifier model, jurisdiction profiles, supervisory evidence portals | Tenant isolation, trust federation, reconciliation, data minimization and independent security review |
| 2033–2035 | Advanced capability governance | Frontier-model evaluations, agent autonomy risk controls, red-team federation, systemic dependency stress tests | Capability-specific safety case, governance ownership, incident drills, monitored deployment boundaries and independent reassessment |

These are proposed internal milestones, not predictions about AGI/ASI arrival or statutory timelines.

### 14.2 Work package backlog

| Priority | Work package | Main outputs | Dependencies |
|---|---|---|---|
| P0 | WP-A Evidence boundary and dashboard honesty | Fix `fictional` flags; timestamp, watermark, evidence state, stale-source UX; stop unsupported `COMPLIANT` claims | Existing fixture audit |
| P0 | WP-B Canonical frontend and shared domain types | Choose one frontend baseline; shared API types; route parity; remove duplicate source fixtures | Product/engineering decision |
| P0 | WP-C Authentication and authorization hardening | Stable secrets from secret manager; fixed JWT validation; RBAC/ABAC server enforcement; session controls | Backend platform |
| P0 | WP-D Logger and WORM truth correction | Local simulation label; durable storage adapter; independent Object Lock verification contract; tests | Storage and key management |
| P1 | WP-E Monitoring service | Scheduler telemetry, monitor heartbeats, evidence freshness and alert lifecycle | Event schema and alert model |
| P1 | WP-F OSCAL 1.2.3 conformance | Model/schema pinning, validation pipeline, control/evidence crosswalk | Canonical framework registry |
| P1 | WP-G Risk engine and uncertainty model | Index definitions, versioning, missingness, uncertainty, threshold approvals | Source data and risk governance |
| P1 | WP-H Prompt governance | Prompt registry, typed variables, policy/eval service, release and rollback | Authorization and evaluation pipeline |
| P1 | WP-I Reporting service | Daily dossier schema, manifests, multi-audience views, signed exports | Evidence plane and source snapshots |
| P2 | WP-J EAIP 0.2 test harness | Schema packages, peer handshake, negative tests, implementation guide | IAM and PDP |
| P2 | WP-K Attestation and ZK evidence | Quote verifier, statement registry, proof receipt, independent verifier | HSM/KMS, attestation source |
| P2 | WP-L D3/Recharts streaming UX | Sequenced streaming, offline/replay, accessibility and virtualization | Telemetry API and canonical SPA |
| P3 | WP-M Federated supervisory exchange | Cross-border policy profile, jurisdiction registry, selective disclosure | Privacy, legal and partner approvals |

### 14.3 Release gates

No release should advance solely because the dashboard is green.

- **Gate 0 — source integrity:** commit provenance, code review, dependency/SBOM, reproducible build.
- **Gate 1 — access control:** authentication, authorization, tenant isolation, secrets handling.
- **Gate 2 — policy:** signed policy bundle, unit/integration tests, deny-by-default behavior.
- **Gate 3 — safety:** adversarial testing, tool-boundary control, containment test, human escalation.
- **Gate 4 — data:** schema, lineage, freshness, privacy classification, retention.
- **Gate 5 — evidence:** signed manifest, independent object read-back, chain verification.
- **Gate 6 — compliance:** system applicability analysis, OSCAL artifact validation, assessor evidence.
- **Gate 7 — operations:** monitored SLO, alerting, rollback, incident playbook, disaster recovery.
- **Gate 8 — approval:** named human owner, residual-risk acceptance, expiry/review date.

## 15. Critical application review — repository snapshot

### 15.1 Current structure observed

The repository currently contains multiple overlapping web application surfaces:

- `gien-platform/`: React 18 + TypeScript + Vite + Tailwind SPA with routes for ExecutiveSummary, SystemicRiskTelemetry, ComplianceMatrix, PromptArchitect, and related governance pages.
- `gien-supervisory-brief/`: a separate React/Vite application with a larger page inventory, including RiskIndices, Compliance, PromptArchitect, ScenarioPlanner, DigitalTwin, and related components.
- `rag-agentic-dashboard/`: generated HTML and dashboard/prototype assets.
- `api/openapi.json`: an OpenAPI 3.1 document with a local development base URL and a small set of health/window/compliance/incidents endpoints.
- Governance schemas, OSCAL artifacts, Rego policies, monitoring scripts, Python loggers, and daily dossier documents.

This creates a multi-application repository, not a single integrated production platform. A frontend consolidation decision and a canonical domain/API contract are prerequisites for reliable feature expansion.

### 15.2 Highest-impact findings

| Severity | Finding | Evidence observed | Impact | Recommendation |
|---|---|---|---|---|
| P0 | Static fixture values are represented as if current operational state | `gien-platform/src/data.ts` includes October 2026 values, `fictional: false` on several synthetic indices, static alert timestamps, and `COMPLIANT` framework states | Misleads executives and auditors; undermines trust | Make every fixture explicitly `SIMULATED`; source dashboards from API responses; remove unsupported compliance labels |
| P0 | Multiple frontend applications overlap | `gien-platform/` and `gien-supervisory-brief/` have separate route/page/data/state trees | Duplicate features drift, different timestamps and labels, inconsistent fixes | Select one canonical SPA; migrate unique capabilities under shared page contracts |
| P0 | WORM/S3 claim conflicts with implementation | Monitoring register B-03 says S3 Object Lock; runbook and logger code describe local-only simulation; v2 logger's retention object is in-memory metadata | Critical audit integrity and retention misrepresentation | Reconcile docs; implement actual storage adapter, read-back verifier, and tests before production claim |
| P0 | UI role/layer selection is not server authorization | React context derives role/layer from query parameters | Users can alter presentation; no proof of actual role privilege | Enforce user/workload claims and object-level authorization on every API |
| P0 | Emergency-stop UI is simulation-only | `gien-platform` handler emits a CRITICAL toast; supervisory-brief component labels the stop UI-only | The screen cannot stop a real workload | Rename “Emergency Stop Demo” or integrate a controlled, authenticated backend command with independent verification |
| P1 | No live streaming in canonical `gien-platform` | Package has React/Vite dependencies but no WebSocket/SSE client or Recharts/D3 dependencies; no backend fetch path in inspected pages | “Live” telemetry cannot be assumed | Add typed API client and event stream after backend contracts are stable |
| P1 | Risk calculations and seeded series are not production models | `data.ts` generates deterministic synthetic trends and hard-coded thresholds | Scores have no calibrated interpretation | Separate risk engine service and methodology registry; add uncertainty and coverage |
| P1 | Compliance matrix includes binary status claims | `Framework.status` accepts `COMPLIANT`; static fixtures show 100% mapped values | May be mistaken for legal or independent assurance | Use `ASSESSED`, `PARTIAL`, `GAP`, `NOT ASSESSED`, `STALE`, `NOT APPLICABLE` |
| P1 | Prompt policy scan is a demo | `gien-platform` PromptArchitect uses fixed scan statuses; `gien-supervisory-brief` uses regular-expression checks | Does not run OPA or an adversarial/evaluation suite | Create policy service, evaluation dataset, versioned prompt registry and review workflow |
| P1 | Export dates and provenance are stale | inspected exports and window labels contain October/November 2026 values | Exports can be internally inconsistent with the latest dossier | Build exports from one pinned manifest, not page constants |
| P1 | API contract is small and lacks security schemes | `api/openapi.json` exposes health/window/compliance/incidents and local server URL; inspected OpenAPI document has no declared security scheme | Incomplete contract for target platform | Version API, declare auth, error, pagination, tenant, freshness and idempotency |
| P1 | Cryptographic service boundary is incomplete | `pqc_worm_logger_v2.py` signs and chains in memory, but inspected code does not perform Kafka/S3 persistence or independent read-back | Code tests cannot prove actual immutable storage | Separate signer, append service, object store adapter and independent verifier |
| P2 | Mobile/navigation and interaction need refinement | Large navigation list and route duplication across SPAs | Cognitive load, harder discoverability and parity | Role-based navigation, responsive information architecture, accessible command search |
| P2 | Chart dependencies are absent from primary SPA | D3/Recharts appear in design documents, not `gien-platform/package.json` | Roadmap promise exceeds implemented dependency baseline | Add selectively after bundle/accessibility/performance review |
| P2 | Toast state uses non-cryptographic random IDs and timers without visible cleanup lifecycle | `contexts.tsx` uses `Math.random()` and `setTimeout` | Non-deterministic UI state; timer cleanup issues under teardown | Use UUID generation appropriate to identifiers and managed timer cleanup; never use UI IDs as security tokens |

### 15.3 Additional backend/security review items

The inspected backend authentication middleware has a `catch (_error)` block that references `error` inside its exception handling path; this requires a regression test and correction. The same file provides process-random fallback JWT secrets when environment secrets are absent, which makes the signing key unstable across restarts and is not an acceptable production secret-management pattern.

The inspected NGINX configuration includes wildcard CORS and CSP allowances for `unsafe-inline` and `unsafe-eval`. Reassess the actual deployed origin requirements, nonce/hash-based CSP, websocket origin checks, API CORS policy, HSTS deployment assumptions, and response-header behavior. Do not assume a config file is active in the public deployment without deployment evidence.

These are source-review findings, not claims that a publicly deployed instance is exploitable. Confirm reachability and deployed configuration before incident classification.

### 15.4 Probing questions for architecture and governance review

#### Product and system boundary
1. Which frontend is the canonical user experience: `gien-platform`, `gien-supervisory-brief`, or a new unified SPA?
2. Which backend is the source of truth for inventory, risk, control assessment, evidence, and alert state?
3. Which environments exist, who owns them, and what is currently deployed versus simulated?
4. Which user tasks must be completed by an executive, regulator, engineering owner, assessor, and auditor?

#### Risk methodology
5. What event or loss does each risk index estimate, over what horizon and population?
6. Who approved normalization, weights, thresholds, missing-data policy, and uncertainty?
7. Can a reviewer reconstruct each displayed value from a source snapshot and calculation version?
8. What prevents a synthetic or stale source from raising a green status?
9. Are `p(doom)` values permanently simulation-only, or is an empirical model being proposed? If empirical, where is the outcome definition and validation record?

#### Security and trust
10. Where are signing keys generated and held? Can the organization revoke them and verify historic signatures after rotation?
11. Does the Object Lock claim correspond to a real bucket, object version, retention mode, legal hold, and independently read-back record?
12. How are human identities, workload identities, service accounts, and emergency credentials separated?
13. Can an agent invoke a tool without a fresh policy check and a resource-scoped capability?
14. How are tenant boundaries tested across REST, WebSocket, search, exports, logs, and background jobs?

#### Compliance and data protection
15. Who decides whether a particular system falls under the EU AI Act and which transitional rule applies?
16. Which entity is the DORA financial entity, what ICT services are in scope, and who owns third-party risk evidence?
17. Where are DPIAs, records of processing, retention policies, and cross-border transfer assessments?
18. Which statements in the compliance matrix are backed by assessor-produced evidence versus generated by fixture code?
19. How are national NIS2 implementing measures and competent-authority differences maintained?

#### Operations and resilience
20. What is the actual run history of each scheduled monitoring job?
21. What happens when the policy engine, identity provider, evidence store, time-series store, or key service is unavailable?
22. Which alerts page a human, which ones hold a release, and who can authorize restoration?
23. Are recovery-time and recovery-point objectives measured in rehearsal?
24. Which required CI checks are actually branch-protection gates?

#### UX and accessibility
25. Can a screen-reader user tell the difference between stale, simulated, live-verified, and unknown?
26. Can a user understand why a threshold changed, who approved it, and how to roll it back?
27. Can an examiner open the evidence supporting a metric without relying on color or a chart tooltip?
28. Do dashboards remain usable with large tables, network interruption, zoom, keyboard-only navigation, and reduced motion?

### 15.5 Prioritized remediation sequence

**Immediate (P0):**
- Correct stale/false `fictional` and `COMPLIANT` labels.
- Reconcile the B-03 WORM description and current logger behavior.
- Add a visible app-wide `SIMULATED / LIVE-VERIFIED / STALE / UNKNOWN` state.
- Fix JWT exception handling and remove insecure fallback secrets.
- Decide canonical frontend and backend API contract.
- Label emergency-stop controls as a simulation until a real controlled operation exists.

**Next (P1):**
- Introduce authenticated API clients and server-side authorization.
- Create risk/control/monitor/evidence schema registries.
- Implement event ingestion, freshness, alert lifecycle, and signed snapshots.
- Pin OSCAL v1.2.3 tooling and validate all artifacts.
- Implement prompt versioning, OPA evaluation, and policy/evaluation evidence.
- Build a real storage adapter and independent WORM verifier.

**Then (P2):**
- Add sequenced WebSocket/SSE delivery and snapshot recovery.
- Add D3/Recharts only where they materially support the user task.
- Add Monte Carlo and stress testing with calibrated assumptions and reproducibility.
- Complete accessibility, load, resilience, and end-to-end tests.
- Pilot EAIP and ZK evidence with two independent implementations/verifiers.

## 16. Governance RACI

| Activity | Accountable (A) | Responsible (R) | Consulted (C) | Informed (I) |
|---|---|---|---|---|
| AI system inventory and intended purpose | System owner | Product/model owner | Legal, DPO, risk | Board, internal audit |
| AI risk assessment and treatment | Chief AI/risk officer | AI risk team | Model validation, security, DPO | Board risk committee |
| EU AI Act applicability | Provider/deployer legal owner | Legal/compliance | Product, engineering, DPO | Internal audit |
| DORA ICT risk and third-party controls | Financial entity management body | ICT risk / resilience | Procurement, security, legal | Supervisors as required |
| ISO 42001 AIMS | AIMS top management | AIMS manager | Process owners, internal audit | Workforce |
| OSCAL artifacts and mapping | Control owner | Governance engineering | Assessor, auditor, legal | Supervisory users |
| Prompt/model release | Model/system owner | ML platform and product team | Safety, security, legal | Impacted users |
| EAIP protocol version | Architecture owner | Platform/protocol team | Security, partner implementers | Governance board |
| Cryptographic keys and WORM | CISO / evidence owner | PKI/KMS/SRE | Internal audit, legal | Board risk committee |
| Incident containment | Incident commander | SRE/security/runtime owner | Legal, system owner, safety | Relevant authorities/users |
| Dossier approval | Supervisory reporting owner | Evidence/reporting team | Control owners, assessor | Executive/supervisory audience |
| Independent assurance | Audit committee / authorized assurance owner | Internal/external auditor | Control owners | Board and supervisors |

## 17. Verification strategy and acceptance tests

### 17.1 Frontend

- Every page shows source state, last update, and window.
- Simulation fixtures cannot be mistaken for live data.
- Role/layer display controls do not grant authorization.
- Keyboard, screen-reader, zoom, reduced-motion, and responsive tests pass.
- Charts provide accessible text/table alternatives.
- Critical alerts remain visible until acknowledged and have a durable detail view.
- Exports reproduce the page's pinned source snapshot and carry provenance.

### 17.2 Backend and API

- Authentication and authorization enforced per endpoint/resource/action.
- Object-level and tenant-level authorization tested with negative cases.
- Input schema, size, rate, pagination, and idempotency validated.
- Secrets are supplied only by managed secret storage.
- Audit event emitted for sensitive action and policy decision.
- Error responses do not leak credentials, prompts, private policy, or stack traces.

### 17.3 Risk and simulation

- A fixed seed and input digest produce the same result under the pinned engine version.
- Missing or stale input yields `UNKNOWN` or degraded confidence, never silent zero.
- Threshold edits require an approved policy release.
- Every risk output includes formula/model version and evidence links.
- Monte Carlo sensitivity and convergence diagnostics are recorded.
- Scenario result clearly distinguishes hypothetical from observed data.

### 17.4 OSCAL and compliance

- Validate against official OSCAL v1.2.3 models/metaschemas.
- Test references, control IDs, artifacts, and source versions.
- Preserve exact source obligations and applicability rationale.
- `NOT ASSESSED` cannot be transformed to `COMPLIANT` by a missing value default.
- POA&M closure requires evidence and an independent reviewer where risk demands it.
- Re-run regression tests when the legal source version or applicability rule changes.

### 17.5 WORM, PQC and ZK

- Mutation, deletion, reordering, truncation, replay, stale key, revoked key, and corrupted signature tests fail as expected.
- Actual immutable storage is configured and independently verified.
- Storage retention mode and expiry are checked via a separate identity.
- Key custody, rotation, revocation, and historic verification are tested.
- ZK proof tests bind the right statement, public inputs, circuit, key, verifier, and source commitment.
- No ZK output is converted to a broad compliance pass.

### 17.6 Monitoring and reporting

- Scheduler record, run event, and evidence result are independently tracked.
- Missed schedules trigger monitor-health alerts.
- Dossiers cannot be generated before window close.
- Duplicate or stale windows are rejected.
- Dossier manifests include repository SHA, input snapshots, schema versions, artifact digests, and verifier status.
- A corrected dossier references its superseded version and does not erase audit history.

## 18. Implementation notes for current repository

Recommended first repository work packages should stay narrowly scoped and use separate PRs:

1. **Evidence label correction:** update `gien-platform/src/data.ts` and related fixture data so all static values are `SIMULATED`; adjust type enums to prevent unsupported binary compliance states.
2. **Monitor register reconciliation:** align `OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md` with `OMNI_SENTINEL_MONITORING_ALERTING_RUNBOOK.md` and the checked-in logger code. Keep production S3 claims unverified until real integration evidence exists.
3. **Security fixes:** add regression tests for backend auth exception handling, stable secrets, token validation, NGINX CORS/CSP, and WebSocket origin/authorization.
4. **Frontend decision record:** select canonical SPA and write migration map. Avoid expanding both applications in parallel.
5. **API contract:** update OpenAPI with authentication, authorization scopes, tenant context, error formats, pagination, idempotency, evidence freshness, and stream snapshot/delta contracts.
6. **Risk model registry:** move indices and thresholds out of UI constants into a versioned backend schema and a methodology document.
7. **Dossier pipeline:** add a schema-validated manifest generator and window-close guard, then integrate export watermark and signature verification.
8. **WORM adapter:** implement actual object-store write and independent read-back, not metadata-only simulation.
9. **OSCAL 1.2.3 migration:** run v1.2.3 validation against existing catalogs, profiles, SSP/AR, and POA&M artifacts; document any compatibility changes before changing production-facing labels.
10. **EAIP pilot:** ship a conformance harness and two distinct test peers before using EAIP in any operational system.

Do not combine all ten work packages into one unreviewable change.

### 18.1 Repository evidence snapshot and delivery dependencies

Repository snapshot SHA: `da2b87dc7ab404af0329ec83538b95201dbd7241` (19 December 2026).

Verified repository observations at the review time:

- `gien-platform/package.json` contains React 18, React Router, Vite, TypeScript, and Tailwind dependencies; it does not declare D3.js, Recharts, or a WebSocket client.
- `gien-platform/src/data.ts` contains fixed/seeded values and stale October 2026 timestamps; several synthetic risk indices are marked `fictional: false`, and framework fixtures use `COMPLIANT`.
- `gien-platform/src/pages/ExecutiveSummary.tsx` contains static posture claims; `SystemicRiskTelemetry.tsx` renders fixed arrays; `ComplianceMatrix.tsx` uses a local fixture matrix; `PromptArchitect.tsx` shows fixed scan outcomes.
- The second app, `gien-supervisory-brief/`, contains expanded pages and a scenario simulator, but remains a separate frontend with separate fixture data and state.
- `api/openapi.json` describes only a small local API surface and does not declare security schemes.
- `OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md` and `OMNI_SENTINEL_MONITORING_ALERTING_RUNBOOK.md` disagree on B-03; the runbook is the more accurate logger boundary description.
- Main's 19 December commit has 11 of 12 inspected workflow runs successful; `Lint Code Base` failed on lowercase `pdf` terminology in the new dossier. PR #392 was opened as a separate one-word casing fix; its latest checks still need review.
- PR #390 is the open evidence-boundary correction for the monitoring register and dossier corrigendum; it is one commit behind current `main` and requires rebase/reverification.
- PR #382 is the separate EU AI Act milestone registry correction; it is four commits behind current `main` in the observed comparison and requires rebase/reverification.
- PR #389 is the open dossier-354 draft for the window ending 20 December 09:00 UTC. It must not be treated as sealed before the close.

These repository states are a point-in-time review, not a statement of the current deployment configuration. Re-check the actual branch, PR checks, workflow logs, and live deployment before release decisions.

## 19. Source register

Primary references reviewed for this specification:

1. Regulation (EU) 2026/1744, amending selected dates and provisions in the EU AI Act: <https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:L_202601744>
2. Consolidated Regulation (EU) 2024/1689 (AI Act): <https://eur-lex.europa.eu/eli/reg/2024/1689>
3. DORA, Regulation (EU) 2022/2554: <https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng>
4. GDPR, Regulation (EU) 2016/679: <https://eur-lex.europa.eu/eli/reg/2016/679>
5. NIS2, Directive (EU) 2022/2555: <https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng>
6. NIST AI RMF 1.0: <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf>
7. NIST AI 600-1 (Generative AI Profile): <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf>
8. ISO/IEC 42001:2023: <https://www.iso.org/standard/42001>
9. NIST OSCAL v1.2.3 model reference: <https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/>
10. NIST OSCAL v1.2.3 patch release notes: <https://pages.nist.gov/OSCAL/about/blog/>
11. NIST FIPS 203 (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
12. NIST FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>
13. NIST FIPS 205 (SLH-DSA): <https://csrc.nist.gov/pubs/fips/205/final>
14. NIST SP 800-227 (KEM recommendations): <https://csrc.nist.gov/pubs/sp/800/227/final>
15. NIST IR 8547 (Transition to PQC Standards, October 2026): <https://csrc.nist.gov/pubs/ir/8547/final>
16. TLS 1.3, RFC 8446: <https://www.rfc-editor.org/rfc/rfc8446>
17. JSON Canonicalization Scheme, RFC 8785: <https://www.rfc-editor.org/rfc/rfc8785>
18. HTTP Message Signatures, RFC 9421: <https://www.rfc-editor.org/rfc/rfc9421>
19. OAuth 2.0 Security Best Current Practice, RFC 9700: <https://www.rfc-editor.org/rfc/rfc9700>
20. JWT Profile for OAuth 2.0 Access Tokens, RFC 9068: <https://www.rfc-editor.org/rfc/rfc9068>
21. DPoP, RFC 9449: <https://www.rfc-editor.org/rfc/rfc9449>

Standards and legal sources must be checked for subsequent amendments, errata, corrigenda, national implementation, and system-specific applicability before operational adoption.

</content>