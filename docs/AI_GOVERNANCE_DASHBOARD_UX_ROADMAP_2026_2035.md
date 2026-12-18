# Sentinel AI Governance Dashboard: UX & Technical Roadmap (2026–2035)

## 1. Vision & Executive Summary
This roadmap defines the implementation of a high-assurance React-based dashboard designed for G-SIFI (Global Systemically Important Financial Institutions) AI oversight. The dashboard transitions from simple observability to autonomous, hardware-rooted containment and zero-knowledge regulatory reporting for AGI/ASI ecosystems.

---

## 2. Technical Stack Recommendation

### Frontend (High-Assurance UI)
- **Framework**: React 19+ with Next.js (App Router) for SSR/ISR.
- **Styling**: Tailwind CSS + Radix UI Primitives (for accessibility/AIGOV-05 compliance).
- **State Management**: TanStack Query (Server State) + Zustand (Client State).
- **Visualization**: Apache ECharts (for high-frequency telemetry) + Mermaid.js (for TLA+ state machine & lineage visualization).
- **Security**: Content Security Policy (CSP) with strict nonce-based execution; vTPM-bound session tokens.

### Backend (The Audit & Policy Plane)
- **Primary API**: FastAPI (Python) or Node.js (Express/Deno) for low-latency governance gates.
- **Policy Engine**: Open Policy Agent (OPA) running as a sidecar for Rego evaluation.
- **Audit Storage**: Kafka (Event Fabric) -> AWS S3 with Object Lock (COMPLIANCE mode) for PQC-WORM evidence.
- **Cryptography**: `pqc_worm_logger.py` integrating ML-DSA-65 and CRYSTALS-Dilithium.
- **Formal Verification**: TLA+ runtime monitors for invariant checking (`SentinelContainmentProtocol.tla`).

---

## 3. Phased Implementation Milestones

### Milestone 1: Foundational Trust & WORM Observability (Q3 2026)
*Focus: Hardware-rooted identity and immutable evidence.*

- **Hardware Attestation UX**: Real-time vTPM/TEE status map showing `PCR_MATCH=TRUE` status across the G-Stack compute nodes.
- **WORM Audit Explorer**: Time-series view of signed audit batches with Merkle-root verification UI.
- **Systemic Risk Pulse**: Initial G-SRI dashboard showing CPU/Memory vs. Risk thresholds.
- **Dependency**: `pqc_worm_logger.py` and `tee_tpm_attestation.go` implementation.

### Milestone 2: Compliance-as-Code & OPA Tooling (Q1 2027)
*Focus: Moving from manual checklists to real-time policy enforcement.*

- **Rego Policy IDE**: In-browser editor for OPA policies with "Dry-Run" simulator against historical telemetry.
- **Annex IV Dossier Factory**: Automatic assembly of EU AI Act technical documentation from telemetry traces.
- **Mapping Visualization**: interactive matrix linking technical OPA rules to NIST AI RMF and SR 26-2 controls.
- **Dependency**: Milestone 1 Audit trails; OPA sidecar deployment.

### Milestone 3: StaR-MoE & EAIP Simulation (Q4 2027)
*Focus: Managing emergent behavior in Mixture-of-Experts financial agents.*

- **MoE Routing Heatmap**: Visualizing expert activation, Shannon Routing Entropy ($H_{sh}$), and Alignment Resonance ($C_{res}$).
- **EAIP Simulator**: "Chaos Engineering" UI to inject adversarial signals and verify Enterprise AI Agent Interoperability Protocol (EAIP) containment.
- **Red Dawn Scenario Runner**: Workflow UX to trigger `Rogue-Yield-Subroutine-99` simulations and record MTTC (Mean Time to Contain).
- **Dependency**: StaR-MoE stabilization layer (SARA/ACR).

### Milestone 4: Zero-Knowledge & OSCAL Automation (2028–2030)
*Focus: Global supervisory interoperability without data leakage.*

- **ZK-Proof Aggregator**: Dashboard for SnarkPack-aggregated compliance proofs for Basel III/IV.
- **OSCAL Export Engine**: One-click generation of machine-readable NIST 800-53/OSCAL 1.1.2 catalogs for regulators.
- **Collective Defense UI**: SIP v3.0 federated risk signal sharing across GIEN institutions.
- **Dependency**: Circom/Groth16 circuits for systemic risk; SIP v3.0 protocol.

---

## 4. Feature Groups & Priorities

| Feature Group | Priority | Target Audience | Primary Metric |
|---------------|----------|-----------------|----------------|
| **Hardware Trust** | P0 | Platform Ops | % Nodes Attested |
| **Audit Integrity** | P0 | Compliance/Audit | PQC Signature Verification |
| **Policy Control** | P1 | Risk Managers | OPA Gate Bypass Count (Goal: 0) |
| **Risk Visualization**| P1 | Board/CRO | G-SRI vs. Threshold |
| **Simulation** | P2 | Red Teams | MTTC (Goal: < 2s) |
| **Interop/OSCAL** | P2 | Regulators | Time to Report Delivery |

---

## 5. Engineering Implementation Guidance

1. **Safety-First UI**: Never allow high-risk actions (e.g., policy overrides) without dual cryptographic authorization (multi-sig) rendered in the dashboard.
2. **Telemetry Aggregation**: Use SnarkPack for ZK-proofs to reduce frontend-to-backend payload size during heavy systemic stress periods.
3. **Formal Parity**: Ensure the dashboard's state transitions match the `SentinelContainmentProtocol.tla` invariants.
4. **Resilient UX**: The dashboard must remain operational via air-gapped EKS failover during `OMNI-BLACK` crisis scenarios.

---
**Version**: 1.0.0
**Status**: DRAFT FOR ARCHITECTURE REVIEW
**Ref**: Sentinel AI Governance v2.4 Stack

## 6. Reference Architecture & Workflow UX

### 6.1 Unified Governance Data Flow
```mermaid
graph TD
    A[Execution Plane: AMD SEV-SNP/Intel TDX] -->|vTPM PCR Logs| B[Attestation Service]
    C[Inference Plane: StaR-MoE Agent] -->|Routing Entropy/Demographic Parity| D[GAI-SOC Telemetry]
    D -->|Signed Events| E[Kafka Audit Plane]
    E -->|WORM Storage| F[AWS S3 Object Lock]
    G[Policy Plane: OPA/Rego] -->|Admission Tokens| A
    H[Verification Plane: zk-SNARK Relayer] -->|SnarkPack Proofs| I[Regulator Dashboard]
    B -->|PCR_MATCH=TRUE| J[OmegaActual Dead-Man Switch]
    J -->|Slashing/Kill-Switch| A
```

### 6.2 Workflow UX: The G-SIFI Control Cockpit
1. **The Pulse (L1)**: Global G-SRI heat-map with real-time stability metrics ($C_{res}$, $H_{sh}$).
2. **The Vault (L2)**: Explorer for PQC-signed WORM audit logs with legal-hold capabilities.
3. **The Gating Engine (L3)**: Visual OPA policy debugger and Annex IV document generator.
4. **The Collective (L4)**: SIP v3.0 interface for inter-institutional "GIEN" collective defense signals.

### 6.3 Implementation Best Practices
- **Standardization**: Adhere to ISO/IEC 42001 (AIMS) for dashboard lifecycle management.
- **Explainability**: Integrate Contextual Attribution Envelopes (CAE) into the UI for GDPR Article 22 compliance.
- **Resilience**: Ensure the frontend can operate in "Offline-First" mode during systemic connectivity failures (DORA compliance).

---
**Prepared by**: AI Governance Architecture Team
**Confidentiality**: Level 4 - Restricted

## 7. Implementation contract for the supervisory dashboards

This section complements the long-form Sentinel v2.4 reference architecture in `docs/reports/SENTINEL_V24_AGI_ASI_GOVERNANCE_ROADMAP_2026_2035.md` with page-level contracts. All values shown before a verified source adapter is connected are **DEMONSTRATION DATA**. The current browser console and local simulation utilities are not live control services; fictional names, thresholds, scores, proofs, signatures, TEE claims and containment outcomes must never be presented as observed, verified, independently assured, or regulator-approved.

### 7.1 Page and service decomposition

| Page/component | Responsibility | Inputs and interactions |
|---|---|---|
| `ExecutiveSummary` | Role-scoped overview of evidence freshness, open exceptions, high-severity alerts, change history and report readiness. | Selects a canonical snapshot and evaluation window; links each claim to source, owner, limitation and evidence status. Role changes presentation only. |
| `SystemicRiskTelemetry` | Risk index trends and scenario comparison for `S_sys`, `G-SRI`, `C-SRI`, `CGR-I`, `CCR-I`, `G-SRI-VII`, `A-SRI`, `P-SRI`, `p(doom)`, `p(doom)_kernel`, `Δ_drift`, and `Δ_OSCAL`. | Recharts for time series/distributions; D3 for dependency graphs and custom sensitivity plots. Every filter has a keyboard-operable equivalent and a table/text summary. |
| `ComplianceMatrixPage` | Versioned requirement-to-control-to-test-to-evidence mapping for EU AI Act, DORA, NIST AI RMF / AI 600-1, and ISO/IEC 42001, scoped to entity, deployment and jurisdiction. | Pinned OSCAL model/schema, citation/version/retrieval date, applicability rationale, mapping owner, limitations and review date. Fictional constructs are a separate namespace, excluded from legal coverage. |
| `PromptArchitect` | Prompt/template lifecycle governance and review evidence. | Immutable versions and diffs; owner, purpose, data classification, model/provider, allowed tools, evaluation results, approvals, expiry and rollback link. Promotion is blocked by missing provenance, failed safety/regression tests, expired approval or policy deny; production activation requires human approval. |
| `RiskSimulationWorkbench` | Reproducible, non-operational Monte Carlo scenario exploration. | Explicit scenario parameters, deterministic seed, model/version, number of trials, distributions, assumptions, confidence intervals and results; no control-plane action is available from a simulation. |

Keep page components presentational. Typed selectors and API clients own validation and authorization; the trusted server owns policy decisions, persistence, signing, proof verification and state-changing commands. Never move signing keys, emergency-stop authority or regulator credentials into browser code.

### 7.2 Evidence and telemetry contracts

A normalized observation includes: `metric_id`, value and unit, definition/version, threshold and threshold version, sample/population and aggregation method, uncertainty, `observed_at`, `window_start`, `window_end`, source identity/type/reference, source clock, classification, model/policy/schema versions, jurisdiction scope, evidence status, verification method/result, verifier version and evidence reference. Status is an enum that preserves `missing`, `stale`, `partial`, `disputed`, `failed`, `demonstration`, `observed`, and `verified`; do not map missing data to zero or silently carry forward a prior point. A `p(doom)` value is a model output with named assumptions, calibration and uncertainty, never an objective measurement of existential risk.

For change streams, use authenticated, tenant-scoped WebSocket or SSE subscriptions with a schema-versioned envelope (`event_id`, `sequence`, `source_id`, `observed_at`, `schema_version`, `payload`, `evidence_ref`). Require replay cursors, bounded queues, heartbeat/timeout handling, duplicate suppression and visible reconnect/staleness state. Client streams may refresh views but cannot authorize mutations. Aggregate large windows server-side; batch updates to charts to avoid rendering on every message.

### 7.3 Risk-sensitivity controls and Monte Carlo UX

- Offer named, versioned sensitivity presets (for example, conservative, balanced, exploratory) with a read-only parameter summary and a custom mode limited to approved parameter ranges. Show which assumptions change and who approved the preset.
- Use labeled sliders plus numeric entry, keyboard support, units, min/max, step, reset and an accessible readout. Validate cross-field constraints server-side; do not encode severity by color alone.
- Every run captures scenario ID, immutable input snapshot, seed, sampler/distribution, trial count, code/model version, UTC run time, quantiles, confidence intervals and warnings. A repeated run with identical inputs and seed must reproduce the same result within the declared numerical tolerance.
- Plot distributions and sensitivity bands, not only a single expected score. Clearly separate parameter uncertainty from model uncertainty and data uncertainty; surface low sample size and tail instability.
- Label outputs **DEMONSTRATION DATA** until a governed metric specification, verified producer, calibration evidence and accountable owner are connected. Monte Carlo output is not a forecast, assurance result or safety guarantee.

### 7.4 OSCAL, regulatory verification and audit boundaries

The current crosswalk file is a narrow demonstration mapping, not a full set of applicable controls. Its omissions mean “no mapping asserted,” not “not applicable.” Keep the OSCAL release pinned to the schema/model version actually validated; treat 1.2.3 as a planned migration only after dual validation, semantic review and a recorded compatibility decision. DORA and EU AI Act mappings require entity/use-case/jurisdiction scoping and legal review. NIST AI RMF is a voluntary framework; ISO/IEC 42001 claims require the organization's adopted authoritative edition and cannot be inferred from a dashboard.

A zero-knowledge proof is `VERIFIED` only after a trusted verifier checks a bound statement, circuit/program version, public-input digest, proof, verifier identity/version and assumptions against identified inputs. “Proof generated” is not “proof verified,” and verified computation does not prove input truth or legal compliance. WORM storage alone does not prove pre-ingest correctness. `pqc_worm_logger.py` remains a local simulation unless object-lock retention is independently read back and the cryptographic chain/signatures are verified with identified keys, algorithm, version and verifier. Use NIST naming precisely: FIPS 203 ML-KEM is key establishment; FIPS 204 ML-DSA and FIPS 205 SLH-DSA are signatures.

EAIP means an organization-defined/experimental interoperability protocol in this roadmap unless an adopted external standard is cited. Version its schemas and capability descriptors, specify identity, authorization, replay protection, error semantics, data classification and conformance tests; do not imply regulator or industry adoption. International reporting is a governed workflow: draft package, deterministic manifest and source links, accountable legal/compliance review, authorized sign-off, explicit transmission, then separately verified receipt/acceptance. Package generation or successful HTTP transmission is not regulatory acceptance.

### 7.5 Delivery milestones and release gates (2026–2035)

| Phase | Engineering outcomes | Exit gate |
|---|---|---|
| 2026–2027: foundation | Canonical metric/evidence schemas, demo-data watermark, access and source boundaries, versioned regime crosswalk, prompt inventory/diff; OSCAL compatibility inventory and dual-validation plan. | Reproducible fixtures; no unsupported “live/verified/compliant” labels; named owners and tests for each mapped control. |
| 2027–2028: operational evidence adapters | Authenticated telemetry ingestion, freshness state, append-only audit API, model/prompt registry, alert history and DORA/AI Act scoped workflows. | Adapter contract tests, authorization tests, stale/missing evidence blocks, cross-tenant isolation and independent source verification. |
| 2028–2030: reproducible simulation and interoperability | Monte Carlo workbench, Recharts/D3 evidence-linked dashboards, EAIP experimental conformance suite, OSCAL 1.2.3 dual validation and proof-verification service pilot. | Deterministic replay; reviewed legal crosswalk; verifier test vectors and documented assumptions; no unapproved production mutations. |
| 2030–2032: controlled operations | Production policy service, role-based approval workflow, independently verified WORM/PQC evidence integration, incident and supervisory package workflow. | Security/privacy review, key lifecycle and retention evidence, tested recovery/rollback, human approvals and signed source records. |
| 2033–2035: adaptive governance research | Evaluate bounded policy adaptation, cross-institution reporting, long-horizon systemic-risk scenarios and crypto-agility/ledger migration. | Formal scope, independent evaluation, legal basis/data-sharing controls and explicit human ratification. Research scenarios remain separate from operational authorization. |

Every phase is gated by current-head CI, dependency and security review, accessibility checks, browser smoke tests, threat-model review and evidence-status checks. A CI pass or generated report does not establish production deployment, independent assurance, regulator acceptance, or the safety of AGI/ASI systems.
