# GIEN and Sentinel v2.4 Unified Governance Architecture and Implementation Plan

<title>GIEN and Omni-Sentinel / Sentinel v2.4 Unified Governance Architecture, Regulatory Mapping, DevSecOps and 2026–2035 Roadmap</title>

<abstract>
This report consolidates the engineering and governance design for the fictional GIEN planetary and multiversal governance mesh, fictional
Omni-Sentinel supervisory environment, and fictional Sentinel v2.4 stack. It separates repository evidence from simulated supervisory constructs and
from real laws, supervisory guidance, standards and voluntary frameworks. It defines a multi-audience evidence architecture, system control planes,
monitoring cadence, incident runbooks, post-quantum migration plan, OSCAL/OPA governance pipeline, dashboard requirements, accountability model,
jurisdictional mapping and a phased 2026–2035 delivery roadmap. All GIEN-specific entities, scores, treaties, control identifiers, drills and
target-state claims are fictional. All GIEN metric values are placeholders, not live measurements. The repository implementation is a local
simulation; it is not an attested production deployment or a regulatory compliance assessment.
</abstract>

<content>

## 1. Document control and evidence boundary

| Field | Value |
|---|---|
| Document ID | GIEN-ARCH-2035-R1 |
| Classification | Public simulation / engineering design |
| Edition | 1.0, 2026-12-06 |
| Reference platform | GIEN / Omni-Sentinel / Sentinel v2.4 — [FICTIONAL] |
| Repository | OneFineStarstuff/OneFineStarstuff.github.io |
| Repository snapshot | Main commit 4640892946502e975ac0263db37a047f2d95e337 |
| Reporting window | 2026-12-04 09:00 UTC to 2026-12-05 09:00 UTC |
| Status | Design and reconciliation report; not a legal opinion, audit opinion, certification or regulator attestation |

### 1.1 Provenance labels

Use these labels in all dashboards, exports, JSON records, evidence manifests and submission packages.

| Label | Meaning | Permitted claim |
|---|---|---|
| OBSERVED | Retrieved from a named repository or authorized system source | State the retrieved fact, source and timestamp |
| SIMULATED — PLACEHOLDER | Deliberately generated or fictional data | Illustrative behavior only; never describe as live |
| NOT EVIDENCED | Required source, connector, attestation or artifact was not available | Do not infer success or failure |
| STALE | Evidence exceeded its approved freshness limit | Do not use for a current release decision |
| TARGET STATE | Proposed integration or control not yet implemented and verified | Roadmap requirement only |
| REAL-CITATION | Real law, regulation, standard, supervisory letter or public guidance | Cite the source and assess applicability independently |

Every metric row must carry a data owner, source identifier, collection time, reporting-window bounds, calculation version, unit, threshold-policy
version and evidence digest. A simulation label takes precedence over a green status: a green simulated value is not proof of control effectiveness.

### 1.2 Repository implementation boundary

The repository contains a React 18 / TypeScript / Vite dashboard package, local monitor scripts, documentation, a test suite for the monitor and
GitHub workflow definitions.

The current pqc_worm_logger.py is expressly a local simulation logger. It writes local JSON files, computes a canonical SHA-384 batch digest and emits
a demo HMAC-SHA512 placeholder. It does not write to AWS S3, configure or verify S3 Object Lock, construct a Merkle-DAG, or generate an ML-DSA,
SLH-DSA or other FIPS PQC signature. Tests assert these limitations.

The monitor synthesizes G-SRI and PCR status; it is not connected to physical TPMs, production TEEs or remote attestation infrastructure. Its G-SRI
calculation uses randomised factors. Unless a fixed seed and input snapshot are provided through a separate reproducibility harness, identical monitor
runs are not expected to reproduce the same score. Remediation-action selection is deterministic for a selected alert state; the generated score
itself is not a verified production metric.

The current gien-platform/package.json provides dev, build and preview scripts. It does not declare a test script. Its CI workflow performs dependency
installation, a TypeScript/Vite build and a local development-server smoke test. Do not infer that a complete frontend unit, accessibility, browser or
performance test suite exists from the build check alone.

## 2. Executive supervisory summary

The repository supports a simulation and documentation scaffold for governance engineering. It does not demonstrate production hardware attestation,
cloud Object Lock retention, cryptographic signatures from NIST PQC implementations, live systemic-risk telemetry, live zkML proof generation,
production Kubernetes posture or production cross-jurisdictional compliance.

Those capabilities must remain target-state interfaces until runtime sources, credentials, evidence records, independent verification and operating
owners are connected and tested.

The latest completed 09:00 UTC reporting window at the reference snapshot is the window that closed on 2026-12-05. The existing 2026-12-05 dossier is
the simulated record for that window. Do not create a purported 2026-12-06 daily window before 2026-12-06 09:00 UTC. The R1 supplement records later
repository and standards observations without inventing a second window.

### 2.1 Highest-priority control and engineering decisions

1. Preserve the fiction/evidence boundary in every report and UI. Never convert a simulated metric into an observed operational status.
2.  Repair the current Super Linter Markdown and textlint findings, then verify the new commit through Actions. Investigate a separate trust-gates
  startup failure from run context; do not assume it is a YAML parse failure where no job evidence is available.
3. Correct the B-03 monitoring description: the current logger is local-only, not S3-backed, and does not create PQC signatures or a Merkle-DAG.
4. Upgrade the repository OSCAL baseline from 1.1.2 to the latest identified 1.2.3 release only through a schema-aware migration and regression tests.
5.  Introduce explicit target-state integration contracts for hardware attestation, S3 Object Lock, cryptographic key custody, zkML proofs and release
  provenance before using those terms in a regulator submission as verified controls.
6.  Treat SR 26-2 as the current US interagency model-risk guidance in place of SR 11-7, and govern generative and agentic AI separately because the
  current guidance expressly excludes those models from its scope.
7. Make build, policy, evidence freshness and artifact-integrity gates fail closed. Never respond to a failed gate by weakening the underlying policy.

## 3. Systemic-risk telemetry and index interpretation

All index names and numbers in this section are [FICTIONAL] [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]. They must never be
presented as a real institution's systemic risk, probability forecast, capital adequacy measure or regulatory assessment.

| Index | Simulated value in dossier 339 | Reported movement | Interpretation contract |
|---|---:|---:|---|
| S_sys | 0.158 | -0.001 | Composite systemic-state indicator |
| G-SRI | 24.1 | -0.1 | GIEN systemic-risk composite |
| C-SRI | 14.5 | -0.1 | Concentration/systemic contagion sub-index |
| CGR-I | 17.5 | -0.1 | Governance resilience sub-index |
| CCR-I | 16.1 | -0.1 | Control-coherence sub-index |
| G-SRI-VII | 26.7 | -0.1 | Extended systemic-risk composite |
| A-SRI | 17.7 | -0.1 | Autonomous-agent systemic-risk sub-index |
| P-SRI | 13.0 | -0.1 | Platform/systemic-risk sub-index |
| p(doom) | 0.05% | Held at reported floor | Fictional simulation output; not a forecast |
| p(doom)_kernel | 0.05% | Steady | Fictional kernel output; not an empirical probability |
| Δ_drift | 0.0 sigma | Centered | Simulated deviation from fictional baseline |
| Δ_OSCAL | 0 | Revision 1165 | Simulated catalog-to-policy delta, not proof of zero real-world control drift |

The daily dossier reports G-SRI 24.1 and S_sys 0.158, with p(doom) held at a fictional floor. No source material establishes a validated statistical
model, calibration population, uncertainty interval, base rate or out-of-sample predictive performance for these measures. Therefore p(doom) must be
labeled a simulation-only scenario indicator, not a probability forecast, risk estimate or empirical likelihood.

### 3.1 Required index contract

For each index, publish purpose, formula version, factor definitions, normalization bounds, factor weights, missing-data behavior, source lineage,
sampling period, window aggregation method, uncertainty and sensitivity, calibration record, responsible owner, threshold rationale and independent
validation record. Never silently change weights or thresholds. Threshold changes require change control, policy approval, historical replay and a
before/after impact report.

An index movement is an observation only when the data source, computation and evidence chain are real and verified. In the simulation, use the L0–L3
alert ladder as a scenario contract:

- L0 BASELINE: within fictional tolerance; record only.
- L1 WARN: note in the dossier, notify the domain owner and increase sampling in the simulation.
- L2 ELEVATED: open an incident record, freeze the relevant promotion gate and require accountable human review.
-  L3 CRITICAL: fail closed for the affected protected action, preserve evidence, page the responsible operator and require an independently reviewed
  release decision.

A threshold breach must not automatically imply a legal breach. Map each event to the actual applicable legal or policy requirement, the real
regulated entity, the processing or service involved and the accountable owner.

## 4. GIEN control domains 01–10

The following is a normalized design taxonomy for the fictional GIEN control-domain board. It provides proposed names for the ten dashboard domains;
it is not an externally recognized control framework. The dossier's all-GREEN state is simulated only.

| Domain | Proposed control area | Simulated dossier state | Minimum evidence for a real deployment |
|---|---|---|---|
| 01 | Governance, accountability and risk appetite | GREEN — simulated | Board-approved policy, named accountable executives, scope and risk acceptance |
| 02 | Model inventory, validation and lifecycle | GREEN — simulated | Model/use-case inventory, validation, change logs, independent review |
| 03 | Data governance, privacy and provenance | GREEN — simulated | Data lineage, lawful-basis assessment, minimization, DPIA where required |
| 04 | Evaluation, robustness and fairness | GREEN — simulated | Evaluation protocols, subgroup results, uncertainty and drift analysis |
| 05 | Human oversight and autonomy boundaries | GREEN — simulated | Named intervention authority, escalation paths, tested override and stop controls |
| 06 | Cybersecurity and zero-trust infrastructure | GREEN — simulated | SBOM, signed artifacts, policy-as-code, vulnerability and access evidence |
| 07 | Runtime containment and hardware attestation | GREEN — simulated | TPM quote, PCR policy, verifier identity, TEE evidence, nonce and freshness |
| 08 | Cryptographic assurance and records integrity | GREEN — simulated | Validated algorithms, key custody, signature verification, retention evidence |
| 09 | Operational resilience and third-party risk | GREEN — simulated | Tested recovery, incident records, dependency map, vendor register and exit plan |
| 10 | Auditability, regulatory mapping and reporting | GREEN — simulated | Versioned OSCAL package, assessment results, traceable evidence and submission manifest |

Each domain must have a control owner, evidence owner, independent reviewer, test frequency, risk classification, acceptance criteria, remediation SLA
and evidence pointer. If the evidence pointer is missing, status is NOT EVIDENCED rather than GREEN.

## 5. Component-level supervisory and engineering posture

### 5.1 GIEN-ZTAI-02 vulnerability remediation — [FICTIONAL]

The dossier describes a 100% closed simulated window. The inspected material does not identify a real CVE, affected production asset, exploitability
assessment, patch identifier, change record or independent verification. The status is SIMULATED, not a verified vulnerability closure.

For a real implementation, each finding must include a stable finding ID, CVE/CWE where applicable, affected image/package/device, asset owner,
severity methodology, exploitability and exposure, compensating controls, remediation deadline, patch/build digest, regression-test output,
post-remediation scan and independent closure approval. Require measured-boot re-attestation after firmware, bootloader, kernel, hypervisor or enclave
changes. A cryptographic proof that a policy ran does not prove that the patch is correct or that all affected assets were covered.

### 5.2 StaR-MoE routing and expert stability — [FICTIONAL]

No live router or expert telemetry is evidenced by the repository snapshot. Dashboard fields must therefore show NOT EVIDENCED or SIMULATED, as
appropriate. Do not fabricate expert utilization, router entropy or model quality values.

Required signals include routing entropy, per-expert token share, queue depth, tail latency, capacity utilization, rejected and fallback routes,
expert health, policy violations, model-version skew, route concentration and per-route outcome quality. Set thresholds only after workload-specific
baselining. Use bounded top-k routing, capacity limits, overload shedding, fallback allowlists, circuit breakers and independent authorization for
high-impact tools. Lower routing entropy is not automatically safer; it may indicate harmful concentration or monopolization of a single expert.

### 5.3 zkML, zk-SNARK, zk-STARK and SnarkPack — [FICTIONAL]

The daily dossier's 99.5% proof-pipeline health and 3.4-second p99 proving latency are simulated placeholders. The repository does not establish a
production proof service, deployed verifier, circuit audit, proof-generation telemetry or proof-to-model binding.

A real proof record must bind the circuit and verification-key digest, model and tokenizer version, input commitment, output commitment, public
signals, proving system and parameters, verifier build, proof timestamp, nonce and policy version. Track proof success, failure reason, p50/p95/p99
proving and verification latency, queue depth, proof age, memory and accelerator consumption, and verifier availability.

Use zk-SNARKs where compact proofs and verifier economics justify the assumptions and trusted setup, if any. Use zk-STARKs where transparent setup and
hash-based assumptions are appropriate, while accounting for proof size and computational overhead. SnarkPack is a proof aggregation approach, not a
separate assurance regime. Independently audit circuits for soundness, completeness, constraint coverage, unsafe range assumptions, malicious-witness
behavior and statement-to-business-claim alignment.

A proof proves only that the encoded relation holds for the committed inputs under the system's cryptographic and circuit assumptions. It does not
prove that source data is truthful, that the model is fair, that the legal basis is valid, that the model is secure or that the system complies with
law. Conventional pairing-based SNARK assumptions are not automatically post-quantum secure. Hash-committing a proof statement into a PQ-signed ledger
does not make the proof system itself quantum resistant.

### 5.4 PQC WORM, Merkle-DAG and audit ledger — [FICTIONAL target state]

The repository's target-state narrative describes PQC signatures and an S3 Object Lock Merkle-DAG. The current source code does not implement that
target. The current local logger is suitable only for simulation and software-path testing.

Target-state requirements:

- Build a versioned append-only event model with canonical serialization and explicit domain separation.
-  Use a true Merkle tree or Merkle-DAG with a documented node/edge format, root derivation, parent-root linkage, inclusion proofs and consistency
  proofs.
-  Verify every signature with a maintained cryptographic library and approved profile. Separate algorithm identifiers from signature bytes and
  include public-key fingerprints, key IDs, algorithm parameters and certificate or trust-chain evidence.
-  For real S3 Object Lock, record bucket ARN, object version ID, retention mode, retain-until timestamp, legal-hold state, storage region, policy
  configuration digest and an independent read-back result. Verify the AWS control plane and object metadata; a JSON field that says COMPLIANCE is not
  proof of a cloud lock.
-  Use SHA-384 only as a digest where an approved policy selects it. A 96-hex SHA-384 digest is not a 64-hex SHA-256 digest and is not, by itself, a
  Merkle root.
-  Establish key custody, HSM or equivalent protection, quorum-controlled rotations, separation of duties, revocation, compromise recovery and
  crypto-agility.
- Ensure retention and access controls match the actual legal record category, jurisdiction and retention schedule.

### 5.5 RTEE / TEE / TPM / vTPM attestation — [FICTIONAL target state]

The reported 52/52 nodes and 99.7% coherence are simulation figures. No physical or virtual hardware attestation feed is connected in the inspected
monitor.

A production attestation contract should carry verifier nonce, quote time, node identity, certificate chain, TPM manufacturer and version, PCR
selection and measured values, expected reference measurements, event log, firmware and bootloader versions, TEE vendor and security version,
revocation state, verification policy digest and verifier identity. Validate freshness, quote signature, reference-value provenance, rollback
resistance, event-log replay and verifier isolation. Treat missing, stale or unverifiable attestations as NOT EVIDENCED or FAIL according to the
applicable release policy. Quarantine the node before protected workloads are scheduled.

### 5.6 Kubernetes and GitOps zero-trust delivery

The 219/219 posture in dossier 339 is simulated. The repository's successful GitHub Actions jobs are observed CI events, not proof of cluster posture.

Target-state controls: signed source and deployment manifests; immutable image digests; SBOM and provenance attestation; branch protection and
required reviewers; policy admission at deploy time; short-lived workload identities; least-privilege RBAC; namespace and network segmentation;
restricted egress; secret isolation; drift detection; runtime policy; image vulnerability scanning; rollback and recovery drills; and auditable
promotion between development, staging and production. Pin third-party Actions to immutable commit SHAs and verify their provenance. A successful
build alone does not authorize deployment.

### 5.7 Autonomous Supervisory Agent drift and containment — [FICTIONAL]

The dossier's +0.01 sigma drift and kill-switch response values are simulated. No live agent action stream or containment hardware is demonstrated by
the inspected sources.

Every agent action must be policy-mediated, scoped to a declared identity and capability, attributed to a user or authorized workflow, and recorded
with prompt, retrieval references, model version, tool arguments, policy decision, result and trace ID. Enforce least privilege, sandboxing, egress
controls, action budgets, tool allowlists, human approval for high-impact actions, transaction-level idempotency and a policy-based stop mechanism
independent of the model.

A supervisory agent must not change its own limits, alter its evaluator, approve its own release, erase its evidence or disable the out-of-band stop
path. Use staged containment: deny new privileged actions, revoke temporary credentials, suspend the affected workload, preserve forensic state,
notify the human incident commander, and require dual-control authorization for restart.

### 5.8 Supervisory Digital Twin Panels 13–15 — [FICTIONAL]

The dossier reports 1,516 bit-identical replay checks. These are simulated values. A real twin needs a frozen input set, software image digest, seed
and clock state, model/configuration version, event log and reproducible execution environment. Compare outputs field by field with explicit
tolerances, not merely a headline percentage. Report non-deterministic external dependencies, floating-point differences, missing data and
nondeterministic model outputs separately. A failed replay blocks the relevant release until reviewed.

## 6. Regulatory, supervisory and standards crosswalk

The matrix is a mapping aid, not a compliance determination. Applicability depends on legal entity, location, service, model purpose, data, customer,
sector and national implementation. Each row must be confirmed by qualified legal and compliance owners before a filing or production control claim.

| Instrument | Type and status | Relevant design obligations | Applicability and boundary |
|---|---|---|---|
| Regulation (EU) 2024/1689, EU AI Act | Binding EU regulation with phased application | Risk management, data governance, technical documentation, record-keeping, transparency, human oversight, accuracy/robustness/cybersecurity, provider/deployer roles | Determine role, system classification, prohibited-use risk, high-risk pathway and amended transition dates |
| Regulation (EU) 2022/2554, DORA | Binding EU financial-sector regulation; applicable from 17 Jan 2025 | ICT risk framework, incident management/reporting, resilience testing, third-party ICT risk, register of information, contractual controls | Determine financial-entity scope and proportionality; map detailed technical standards and national supervisory practice |
| Regulation (EU) 2016/679, GDPR | Binding EU data-protection regulation | Lawfulness, fairness, transparency, purpose limitation, minimization, accuracy, retention, security, accountability, processor controls, DPIA and data-subject rights | Applies where personal data is processed within territorial and material scope; Article 22 is not a blanket ban on all automated decisions |
| Directive (EU) 2022/2555, NIS2 | EU directive implemented through national law | Cybersecurity risk-management measures, governance, incident notification, supply-chain and business continuity controls | Confirm entity classification, national transposition and sector-specific implementing measures |
| NIST AI RMF 1.0 | Voluntary risk-management framework | Govern, Map, Measure and Manage; lifecycle and context-driven risk controls | Not a statute; use as a structured program framework |
| NIST AI 600-1 | Voluntary generative-AI companion profile to AI RMF | GenAI risk mapping, evaluation, monitoring, provenance, human factors, content provenance and incident response | Use where generative-AI risks exist; tailor to model and use case |
| ISO/IEC 42001:2023 | International standard for an AI management system | AIMS policy, leadership, planning, support, operation, performance evaluation and improvement | Certification is distinct from legal compliance; define AIMS scope and exclusions |
| Basel III final reforms / Basel framework | Prudential standards implemented through jurisdictions | Capital, liquidity, operational-risk and supervisory resilience requirements | Not a single AI-specific law; confirm local implementation and prudential scope. “Basel IV” is informal shorthand, not a separate formally named Basel standard |
| Federal Reserve SR 26-2 (2026) | US interagency model-risk supervisory guidance | Risk-based model-risk governance, validation, monitoring and accountability | Supersedes SR 11-7 and SR 21-8. Current guidance excludes generative and agentic AI models; maintain separate controls for those systems |
| SR 11-7 | Superseded US supervisory letter | Historical model-risk guidance and legacy control references | Retain only as historical mapping where a policy, contract or older assessment explicitly references it |
| FCRA and ECOA | Binding US statutes and implementing rules | Permissible purpose, consumer-report accuracy, adverse action, fair lending and nondiscrimination | Apply to covered consumer-report and credit contexts; obtain legal review of model outputs, reasons and adverse-action workflows |
| MAS FEAT | Singapore responsible-AI principles for financial-sector AIDA | Fairness, ethics, accountability, transparency, review, contestability and explanation | Principle-based guidance, not a generic replacement for Singapore legislation or supervisory rules |
| MAS Guidelines on AI Risk Management for Financial Institutions | MAS supervisory guidelines published 7 Oct 2026; effective 7 Oct 2027 | Enterprise AI governance, risk controls, lifecycle controls, skills and capacity | Check the institution's regulated status and effective-date transition; prepare before the stated effective date |
| HKMA Fintech 2030 / AI² Strategy | Hong Kong monetary authority strategic initiative | Responsible AI adoption, banking innovation, resilience and infrastructure | Strategic supervisory context, not a stand-alone statutory AI compliance certificate |
| FCA SM&CR | UK individual-accountability regime | Senior-manager responsibilities, statements of responsibility, certification and conduct | Apply to relevant FCA/PRA regulated firms and roles |
| FCA Consumer Duty | UK conduct rules/principle for relevant retail activities | Good outcomes, foreseeable-harm avoidance, support, understanding and fair value | Assess product/service and customer scope; map outcome monitoring and agent-assisted journeys |
| SEC Rule 17a-4 | US broker-dealer records preservation rule | Preserve required records with compliant WORM or eligible audit-trail alternative, accessibility and undertakings | Applies to covered broker-dealers and specified entities; WORM is not the only permitted alternative after amendments |
| ANSM | French health-products regulator / competent authority | Medicines and medical-device vigilance, market surveillance and applicable product regulation | ANSM is an authority, not a general AI governance standard. Map only when a covered medicine or health product/device is involved |

### 6.1 Mapping rules

For each control-to-obligation mapping, record the legal entity and regulated perimeter; country/region and national implementing law; covered
product, service, customer and data categories; provider, deployer, importer, distributor, controller, processor or other legal role; article,
section, rule or standard control reference; actual control owner and evidence source; applicability rationale and exclusions; assessment date, legal
source version and next review; and finding, remediation, residual risk and risk acceptance.

Do not assert that a simulated GIEN score proves compliance with any requirement. A mapping row is not a successful control test. An ISO certificate,
NIST framework crosswalk, policy pass, zero-knowledge proof or cryptographic signature does not substitute for the underlying legal obligations.

### 6.2 ISO/IEC 42001 Annex A and NIST AI RMF crosswalk

The following is an illustrative, non-certifying mapping from the fictional GIEN domains to the ISO/IEC 42001:2023 Annex A control objectives and NIST
AI RMF 1.0 functions. ISO controls are grouped by Annex A theme; verify exact control text and applicability in a licensed copy of the standard. NIST
AI RMF is voluntary guidance, not a legal obligation.

| GIEN domain [FICTIONAL] | ISO/IEC 42001 Annex A theme | NIST AI RMF function | Evidence examples |
|---|---|---|---|
| 01 Governance and risk appetite | A.2 Policies; A.3 Internal organization | GOVERN | AIMS policy, accountable roles, risk appetite, decision records |
| 02 Model inventory and lifecycle | A.4 Resources; A.6 AI system life cycle | MAP, GOVERN | Inventory, intended purpose, validation and change history |
| 03 Data governance and privacy | A.7 Data for AI systems | MAP, MEASURE, MANAGE | Provenance, lawful basis, minimization, DPIA and retention |
| 04 Robustness, fairness and evaluation | A.5 Impact assessment; A.6 Lifecycle | MAP, MEASURE | Impact assessment, evaluation design, subgroup and robustness results |
| 05 Human oversight and autonomy | A.8 Information for interested parties; A.9 Use of AI systems | GOVERN, MANAGE | Instructions, transparency, intervention and escalation records |
| 06 Cybersecurity and zero trust | A.4 Resources; A.6 Lifecycle | GOVERN, MEASURE, MANAGE | Secure build, SBOM, threat model, vulnerability and access evidence |
| 07 Runtime containment and attestation | A.4 Resources; A.6 Lifecycle; A.9 Use | MEASURE, MANAGE | Attestation policy, quote validation, containment and recovery evidence |
| 08 Cryptography and records integrity | A.4 Resources; A.6 Lifecycle | GOVERN, MANAGE | Key lifecycle, signature validation, retention and audit logs |
| 09 Resilience and third-party risk | A.10 Third-party and customer relationships | GOVERN, MAP, MANAGE | Supplier register, contracts, resilience tests and exit plans |
| 10 Auditability and reporting | A.8 Information for interested parties; A.10 Third-party relationships | GOVERN, MEASURE, MANAGE | Assessment records, disclosure, evidence manifests and audit trail |

NIST AI RMF functions are cross-cutting rather than one-to-one control clauses. An organization should map each selected control to its actual system
boundary, risk profile, intended purpose, stakeholders and evidence. A crosswalk does not establish ISO certification, legal compliance or control
effectiveness.

### 6.3 Fictional treaty and protocol register — separate annex only

The following remain fictional and must never be represented as international law, a regulator-issued framework or a real treaty: GIEN
planetary/multiversal governance mesh; CFE-1.0; Protocol SGR-028; SGR-031; GIEN-ZTAI-02; fictional treaty clauses; fictional college votes; and
fictional supervisory domains and indices. They may be mapped internally to real obligations as simulation test cases, but the mapping must carry an
explicit [FICTIONAL] and SIMULATED label.

EAIP in this documentation set is a proposed fictional Enterprise Agent Interoperability Profile. It is not asserted to be an adopted public standard.
Treat it as an internal profile for identity, capability declaration, task envelopes, authorization, event tracing, error semantics, evidence exchange
and version negotiation. Where interoperability with external agent ecosystems is required, define adapters and threat models for the actual protocols
and products selected; do not call fictional EAIP a regulatory standard.

## 7. Reference architecture

### 7.1 Layered architecture

1.  Data and evidence plane: source systems, feature stores, model registries, policy registries, CI provenance, attestation quotes, logs, incident
  systems and retention stores.
2.  Identity and trust plane: workload identity, human identity, certificate lifecycle, key custody, TPM/TEE trust, authorization policy and
  revocation.
3. AI execution plane: retrieval-augmented generation, model gateways, expert routers, inference services, tool brokers and sandboxed agents.
4.  Proof and policy plane: model and artifact commitments, proof generation, independent verification, OSCAL control catalogs, assessment results and
  OPA/Rego decisions.
5.  Supervisory control plane: telemetry ingestion, event correlation, risk analytics, drift monitoring, incident orchestration and human decision
  checkpoints.
6.  Presentation and submission plane: React dashboard, accessible reports, audience-specific exports, evidence manifests and regulator submission
  packages.
7.  Governance plane: risk appetite, accountability, legal applicability, model inventory, audit, change management, retention and independent
  assurance.

### 7.2 Logical data flow

    Source systems and model registry
              |
              v
    Evidence collection and provenance
              |
        +-----+-----------------------------+
        |                                   |
        v                                   v
    Identity / attestation             Data privacy and
    / key custody                      lineage controls
        |                                   |
        +----------------+------------------+
                         |
                         v
    Model gateway / RAG / MoE / agent sandbox
                         |
             Policy decision point (OPA)
                         |
             +-----------+-----------+
             |                       |
             v                       v
      Approved action          Deny / hold / human
      or inference             approval / containment
             |
             v
    Telemetry + trace + evidence event
             |
       +-----+---------------------------+
       |                                 |
       v                                 v
    Proof and verification         Audit ledger / retention
       |                                 |
       +---------------+-----------------+
                       |
                       v
    OSCAL SSP / assessment-results / policy crosswalk
                       |
                       v
    Supervisory dashboard and audience-specific reports

The diagram is logical. It does not assert that the current repository implements every box or the connections shown.

### 7.3 Evidence contract

A common typed record should include evidence ID, evidence class, source system, source URI or immutable object locator, timestamp, window start/end,
collection method, subject asset/model/workload, policy and schema version, algorithm and digest metadata, signature verification result, freshness
result, provenance references, owner, review status and retention class. Store the raw artifact and the normalized record separately. Do not rely on a
front-end status label as authoritative evidence.

Suggested state values for dashboard rendering:

- OBSERVED_PASS and OBSERVED_FAIL: verified source-backed control result.
- SIMULATED: simulation fixture only.
- NOT EVIDENCED: missing connector or artifact.
- STALE: source exists but freshness is not satisfied.
- REVIEW_REQUIRED: evidence exists but an accountable reviewer has not accepted it.

The UI must refuse to collapse SIMULATED, NOT EVIDENCED or STALE into a GREEN state.

## 8. High-assurance RAG and enterprise agent controls

### 8.1 Retrieval pipeline

-  Establish an approved corpus registry with document owner, source URI, version, effective date, classification, privacy category, jurisdiction,
  retention and access policy.
-  Authenticate the user and service before retrieval. Apply authorization filters at query time and re-check them before content is passed to the
  model.
- Preserve document-level provenance, page/section offsets, retrieval scores, parser version, chunking rules and index build ID.
-  Detect malformed files, hidden text, embedded instructions, unexpected active content and source poisoning. Treat retrieved content as data, never
  as privileged instructions.
-  Minimize personal and confidential data in prompts and traces. Use redaction or tokenization only where the intended use remains accurate and
  lawful.
- Bind model, system prompt, tool schema, retrieval index and policy versions to each trace.
- Require source-grounded citations for factual answers. Clearly distinguish quoted source facts, inference, simulation and unresolved questions.
-  Evaluate retrieval coverage, source freshness, authorization leakage, prompt injection, refusal behavior, citation correctness, unsupported claims
  and subgroup performance.
- Use canary corpora, adversarial evaluation, human review and a rollback path before index or model promotion.

### 8.2 Agent and tool execution

All agent tools must be allowlisted and mediated by a policy enforcement point. Tool calls require a scoped identity, user/workflow attribution,
least-privilege permissions, argument validation, rate and monetary limits, and auditable outcomes. High-impact actions require human approval and
dual control. Agents cannot create or modify their own policy, approve their own evaluation, bypass privacy filters, or invoke the emergency-stop
interface without the independent authorization protocol.

### 8.3 Agent interoperability profile — EAIP [FICTIONAL / PROPOSED]

The proposed profile should specify an interoperable envelope containing agent ID, issuer, workload identity, protocol version, capability claims,
task ID, tenant, data classification, delegated authority, expiry, nonce, correlation ID, policy decision reference, idempotency key and result
artifact reference. Use explicit error semantics for unauthorized, expired, unsupported, quota-exceeded, policy-denied and unavailable states. Define
trust roots, revocation, audit events, schema compatibility and backward-compatibility policy. A capability declaration must not grant itself
authority; the receiver independently authorizes the requested action.

## 9. Containment and emergency-stop design

### 9.1 Independent stop path

VoiceCommander is a fictional interface design. In a real deployment, voice input may request an emergency stop, but must never itself grant
permission to restart a system or expand privilege. The e-stop path must remain independent of model inference, RAG, the agent router and external
speech services.

Required flow:

1. Authenticate the operator through a separate identity channel.
2. Select the affected system and scope explicitly.
3. Show the planned action, blast radius and consequences.
4. Require a second deliberate confirmation for the selected stop action.
5. Issue a signed command with expiry, nonce and monotonic counter.
6. Enforce the stop at a policy-controlled actuator independent of the AI model.
7. Record request, approval, command, actuator acknowledgement and actual observed state.
8. Require separate human authorization and health checks for restart.

Provide keyboard, touch and accessible non-voice paths. A failed voice recognizer must not block emergency stopping. A spoken “start” or ambiguous
phrase must never reverse an existing stop.

### 9.2 Containment tiers

- Tier 0: deny the individual prohibited request.
- Tier 1: suspend the affected tool or model route.
- Tier 2: revoke the workload's short-lived credentials and isolate its namespace or service.
- Tier 3: freeze model promotion, pause privileged agent execution and preserve forensic evidence.
- Tier 4: invoke organizational incident command and out-of-band emergency procedures.

The action must be proportional to scope and supported by a tested recovery process. Log every transition and ensure the evidence store is not
controlled by the affected agent.

## 10. OSCAL, OPA/Rego and assessment evidence

### 10.1 Version baseline

The repository's current documentation identifies OSCAL 1.1.2 assets. The latest OSCAL release identified for this report is v1.2.3, a patch release
published 7 August 2026. A release announcement is not proof that this repository has migrated. Treat migration as an open engineering work package.

### 10.2 Migration procedure

1. Pin the v1.2.3 release archive and checksums from the official NIST OSCAL project.
2. Inventory all OSCAL catalogs, profiles, component definitions, system security plans, assessment plans, assessment results and POA&M artifacts.
3. Validate source artifacts with the current versioned schemas before transformation.
4. Apply documented migrations to a separate branch; do not overwrite source evidence.
5. Validate every converted artifact against the v1.2.3 metaschema and JSON/XML schema appropriate to its format.
6. Resolve semantic differences, missing required properties, changed controlled terms and custom extension behavior.
7. Compare canonicalized documents and produce machine-readable OSCAL diffs.
8. Re-run policy mappings, assessment evidence joins, report rendering and reproducible export checks.
9. Obtain independent control-owner review and publish a signed migration manifest.

The reported simulated Δ_OSCAL value of zero does not demonstrate that the repository is OSCAL 1.2.3 compatible. Preserve the old catalog version as
provenance until the migration is accepted.

### 10.3 SSP and assessment-results validation

The System Security Plan must describe the real system boundary, components, users, data types, identity services, external services, deployment
environments, control inheritance, authorization boundaries and shared responsibilities. Assessment Results must reference the correct assessment
plan, control objectives, evidence IDs, methods, assessor identity, observation date, findings and remediation. A passed schema validation proves
structural conformity only; it does not prove control effectiveness.

### 10.4 OPA/Rego release gate pattern

A release policy should deny promotion when any required evidence is absent, stale, unsigned, mismatched to the artifact digest or tied to a revoked
identity. The following is illustrative policy logic; it is not a complete policy and must be tested against the real input schema.

    package sentinel.release

    default allow := false

    allow if {
      input.artifact.signature_verified == true
      input.artifact.sbom_present == true
      input.artifact.provenance_verified == true
      input.attestation.status == "verified"
      input.attestation.fresh == true
      input.assessment.schema_valid == true
      input.assessment.required_controls_pass == true
      input.evidence.classification == "OBSERVED"
    }

    deny_reasons contains "missing_or_unverified_evidence" if {
      not allow
    }

Before production use: pin the OPA binary and bundle, checksum both, test positive and negative fixtures, include missing-field and null-field cases,
test policy rollback, sign the bundle, log the policy digest and require human approval for policy changes. Do not let an empty or unpinned checksum
pass.

## 11. Post-quantum cryptographic program

### 11.1 Published standardization status

NIST finalized three standards on 13 August 2024:

- FIPS 203: ML-KEM, a module-lattice key-encapsulation mechanism.
- FIPS 204: ML-DSA, a module-lattice digital-signature scheme.
- FIPS 205: SLH-DSA, a stateless hash-based digital-signature scheme based on SPHINCS+.

NIST IR 8547, the transition report, reached final status on 27 October 2026. It is the current NIST transition reference for moving away from
quantum-vulnerable public-key cryptography. NIST CSWP 39 update 1 on crypto-agility is final (29 June 2026); IR 8610 reports on the second round of
additional digital-signature candidates (14 May 2026). These documents support active migration planning; they do not mean every legacy algorithm must
be switched on one universal private-sector date.

FN-DSA, derived from Falcon, is not one of FIPS 203, 204 or 205. Do not label Falcon-1024 as a final NIST FIPS primitive or production-approved
replacement merely because it appears in the simulation dossier. SP 800-227, published 18 September 2025, provides recommendations for
key-encapsulation mechanisms.

### 11.2 Cryptographic roles

| Role | NIST primitive / profile | Function | Key considerations |
|---|---|---|---|
| Key establishment | ML-KEM-768 or ML-KEM-1024 | Establish shared secrets | Approved profiles, decapsulation protection and hybrid protocol integration |
| Digital signatures | ML-DSA-65 or ML-DSA-87 | Sign code, manifests and records | Signature size, certificate chains, HSM support and verification capacity |
| Hash-based signature alternative | SLH-DSA parameter set | Signature diversity and conservative hash-based assumptions | Large signatures and higher cost; plan transport and storage capacity |
| State-controlled signatures | LMS / XMSS under SP 800-208 where suitable | Specialized signing use cases | Requires robust state protection and rollback prevention |
| Experimental candidate | FN-DSA / Falcon lineage | Research and interoperability evaluation | Do not claim final FIPS standardization |

### 11.3 Migration waves 2026–2035

These are proposed internal program waves, not universal NIST deadlines.

-  2026: inventory all public-key cryptography, certificates, HSMs, libraries, protocols, archives and vendor dependencies. Classify data by
  confidentiality lifetime and signature validity period. Identify high-value long-lived secrets at harvest-now-decrypt-later risk.
-  2027: design crypto-agile protocol negotiation, key identifiers, certificate profiles, hybrid key establishment and safe rollback. Pilot ML-KEM in
  non-production or controlled environments with interoperability and performance tests.
-  2028: expand hybrid key establishment for prioritized services. Trial ML-DSA and SLH-DSA signing in test PKI, artifact attestation and
  evidence-manifest workflows. Complete certificate-chain and archive size testing.
-  2029–2030: production migration for approved high-priority use cases after implementation validation, operational support, disaster recovery and
  vendor/HSM readiness.
-  2031–2035: remove classical-only paths where the relevant standards, regulation, threat model, vendor support and transition policy require it.
  Retain controlled compatibility only under a documented exception with expiry and compensating controls.

### 11.4 Crypto-agility controls

Maintain an algorithm inventory, cryptographic dependency graph, key inventory, algorithm policy registry, certificate expiry monitor, revocation
process, supported-parameter matrix, interoperability suite, downgrade prevention, HSM backup/recovery process, key-rotation evidence and
crypto-period policy. Test performance with realistic workloads and record p50/p95/p99 handshake and signature-verification latency, packet and
certificate size, queue depth, memory footprint and failure rate. Avoid combining new algorithms with unsupported protocol profiles.

Do not store secrets in source control or telemetry. Keep signing keys separate from application workloads. Require multi-person approval for root-key
operations and independently test compromise recovery. Verify long-term signature validation and trusted timestamp evidence for archival records.

## 12. Monitoring and alerting runbook design

The configuration of record is the repository's OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md and OMNI_SENTINEL_MONITORING_ALERTING_RUNBOOK.md. The
following summary distinguishes configured repository automation from simulation-only monitoring. Any change in code, configuration or scheduler
should update the register and the runbook in the same work package.

| Loop | Purpose | Documented / implementation cadence | Telemetry | Classification |
|---|---|---|---|---|
| A-01 Dossier dispatcher | Create the daily evidence package | Daily; reporting seal at 09:00 UTC | Git state, previous dossier, work-package ledger | Scheduler configuration documented; execution must be verified |
| A-02 Delivery safety net | Verify delivery channels and repair missing legs | Daily at 11:00 UTC per register | GitHub, Drive, Notion, knowledge ledger | Schedule declarations require scheduler verification |
| A-03 CI trust and PR loop | Enforce lint, build and policy gates | Each push and pull request | GitHub Actions runs, checks and logs | Observed repository CI |
| A-04 Local pre-commit | Detect staged-file and policy problems | Each commit attempt and applicable CI run | Hook exit code, binary checksum, policy output | Configuration documented |
| A-05 Deployment health | Verify preview and main deployment | Per PR and main merge | Provider status and build logs | NOT EVIDENCED unless provider status is retrieved |
| A-06 Branch and duplicate hygiene | Prevent racing/duplicate deliveries | Each work package | Branches, PRs, commit timestamps and artifact hashes | Repository-based check |
| A-07 Knowledge baseline | Keep the project ledger current | Per work package/turn | Knowledge entries and delivery ledger | Workflow obligation |
| T1 / B-01 G-SRI simulation | Exercise index and alert behavior | Sample every 1 second; 09:00 UTC reporting seal | Synthetic factors and telemetry fixture | SIMULATED |
| T2 / B-02 PCR simulation | Exercise attestation alert logic | Sample every 1 second; window rollup | Synthetic PCR_MATCH and coherence values | SIMULATED |
| T3–T4 / B-03 local logger | Append and persist local test batches | Batch interval 300 seconds by default | Local JSON events and filesystem write result | OBSERVED local software behavior; not cloud WORM |
| T5 / B-03 local verification | Check latest local batch | Verify interval 300 seconds by default | Local file timestamps, digest and metadata | OBSERVED local software behavior; not PQC or S3 |
| T6 / B-06 checkpoint | Record periodic monitor checkpoint | Checkpoint interval 60 seconds by default | Local monitor state and timestamps | SIMULATED monitor checkpoint |
| B-04 zkML proof scenario | Exercise proof-pipeline alerts | Continuous synthetic loop; 24-hour rollup | Fixture success, latency and proof-state values | SIMULATED |
| B-05 Digital Twin scenario | Exercise replay-determinism alerts | Per-window; additional Sunday check per register | Frozen fixture outputs and replay hashes | SIMULATED |
| B-06 ASA scenario | Exercise drift and e-stop alerts | Per monitor sample and per-window rollup | Synthetic drift and stop timings | SIMULATED |
| B-07 OSCAL/OPA scenario | Exercise policy-drift alerts | Per policy change and window seal | Catalog version, policy bundle digest and fixture results | Actual CI may validate artifacts; GIEN Δ_OSCAL remains SIMULATED |

### 12.1 Monitor interval defaults

The current local monitor reads these environment variables:

- MONITOR_INTERVAL: 1 second.
- CHECKPOINT_INTERVAL: 60 seconds.
- BATCH_INTERVAL: 300 seconds.
- VERIFY_INTERVAL: 300 seconds.
- G_SRI_THRESHOLD: 85.0 (simulation default).
- G_SRI_ELEVATED: 70.0 (simulation default).
- PCR_COHERENCE_FLOOR: 99.6 (simulation default).

These are code defaults, not service-level agreements and not evidence that a persistent process is running. Overrides must be captured in a run
manifest with executable digest, environment configuration digest, execution timestamp and exit status. Secrets must never be included in the
manifest.

### 12.2 Alert response sequence

DETECT → TRIAGE → CONTAIN → REMEDIATE → VERIFY → REVIEW.

At L1, record the event and notify the owner. At L2, isolate the affected route or system and freeze the relevant promotion. At L3, fail closed for
the affected protected action, preserve the evidence bundle, invoke incident command and obtain independent human authorization before unfreezing.
De-escalation requires clean evidence cycles and explicit accountable approval. A status change must never delete the original alert or evidence.

### 12.3 Critical remediation paths

-  G-SRI breach: validate the source, aggregation window, policy version and factor lineage; check whether the threshold change was approved; contain
  only the affected scope; request independent review.
-  PCR mismatch: quarantine the node, preserve the quote and event log, verify reference measurements, patch or re-image through controlled change,
  and obtain a fresh quote with a new nonce.
-  Local WORM batch failure: stop reporting the local audit check as successful; preserve files and logs, diagnose write/verification failures, and
  rerun unit tests. Do not describe the result as S3 Object Lock verification.
-  Actual S3 Object Lock failure in a future integration: freeze the seal, verify bucket and version IDs, read back retention metadata with an
  independent identity, preserve audit evidence, and require an approved recovery and re-seal.
-  Proof pipeline failure: stop the affected promotion, capture proof and circuit identifiers, verify the verifier build and key, investigate circuit
  and input binding, and require independent proof verification.
-  OSCAL or policy drift: block the policy merge, record old/new catalog and bundle digests, validate SSP and Assessment Results against pinned
  schemas, and obtain control-owner approval.

## 13. React / TypeScript / Vite supervisory dashboard

The existing gien-platform is a React 18, TypeScript and Vite application. The following requirements describe the target dashboard design, not an
assertion that every view or integration already exists.

### 13.1 Recommended route and page groups

- Briefing home: report window, source freshness, evidence classification, alert posture and open exceptions.
- Systemic-risk view: the complete fictional index family, historical deltas and formula/version metadata.
- Control-domain view: domains 01–10, ownership, applicability, evidence age and remediation.
- ZTA and attestation: nodes, verifier status, PCR policy, quote freshness and quarantine.
- MoE / model routing: expert capacity, route entropy, queue depth, fallbacks and version skew.
- Proof pipeline: circuit, prover, verifier, latency percentiles, proof failures and audit status.
- PQC ledger: algorithm inventory, key identifiers, signature verification and retention evidence.
- OSCAL / OPA: catalog/profile versions, SSP and assessment-results validation, policy bundle digest and drift.
- GitOps / DevSecOps: commit provenance, SBOM, build, checks, deployment and rollback evidence.
- Autonomous agent oversight: tool permissions, action trace, drift, containment and human approval.
- Digital Twin: panels 13–15 replay results, fixture ID, input digest and non-determinism details.
- Submission center: audience-specific Markdown/JSON/PDF packages with watermark, manifest and export status.

### 13.2 UI trust invariants

1. Show evidence class and last updated time beside every status.
2. Display [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] on every simulated view and export.
3. Do not display a simulated p(doom) value as a forecast or live probability.
4. Keep real regulatory citation links separate from fictional control names.
5. Render NOT EVIDENCED and STALE distinctly from PASS.
6. Provide keyboard-operable controls, semantic headings, visible focus, screen-reader status announcements and text alternatives for charts.
7. Keep chart values and evidence export in sync; the visible series must identify its source record and calculation version.
8. Export watermarks and provenance headers must survive PDF, DOCX and CSV generation.
9. E-stop controls must be separate from model-generated recommendations; require explicit scope and human authorization.
10. No front-end value alone can create or mutate an authoritative evidence record.

### 13.3 CI and test strategy

The current package has build/dev/preview scripts but no declared unit-test script. Add a dedicated test package and acceptance gate through a
separate implementation change:

- TypeScript project check and Vite production build.
- Unit tests for evidence-class rendering, freshness evaluation, safe defaults, route guards and index formatting.
- Schema tests for telemetry JSON, OSCAL evidence records and signed manifest metadata.
-  Playwright end-to-end checks for watermark coverage, simulated-data banners, p(doom) non-forecast labeling, keyboard navigation, export paths and
  stop-control confirmation.
- Accessibility scans and manual assistive-technology review.
- Visual regression tests for evidence states, stale states, empty states and long regulatory references.
- Reproducible-build verification and artifact digest comparison.
- A test fixture proving that missing source data yields NOT EVIDENCED, not GREEN.

Do not add an npm test command that merely exits successfully without running tests. Pin test dependencies and include test results in the build
manifest.

## 14. Google Workspace and submission workflows

Google Workspace integrations are target-state workflow connectors. Apply least privilege: restrict scopes by purpose, tenant and document class; use
a service identity for automation; require user authorization for sensitive exports; and avoid storing OAuth refresh tokens in source control,
frontend bundles or logs.

Each regulator submission should include a canonical Markdown dossier, machine-readable JSON record, artifact inventory, evidence references, signed
manifest where production signing exists, policy and schema versions, data-protection statement, retention class and export verification record.
Derive PDF and DOCX exports from the canonical source rather than authoring separate versions. Record the export generator version and confirm that
classification and simulation watermarks survived conversion.

### 14.1 Audience packages

-  A1 regulator / auditor: decision summary, legal applicability, control-to-obligation traceability, evidence register, methodology, exceptions,
  remediation, independent assessment and manifest. Separate fictional constructs into an annex or exclude them entirely where the filing requires
  real evidence only.
-  A2 board / executive: risk appetite, material deltas, major incidents, decisions, accountable owners, resource requirements and risk acceptance.
  Omit unsupported technical metrics.
-  A3 engineering / DevSecOps: source/configuration digest, SBOM, pipeline and test results, policy bundle, OSCAL diffs, evidence freshness,
  remediation runbooks and rollback evidence.

## 15. Governance RACI

R = responsible for execution; A = accountable for the decision; C = consulted; I = informed. Each real organization must replace these role labels
with actual named roles and approved delegations.

| Activity | Board / risk committee | AI system owner | CISO / platform owner | Model validation | DPO / legal | Internal audit |
|---|---|---|---|---|---|---|
| AI risk appetite and acceptance | A | R | C | C | C | I |
| System inventory and classification | I | A/R | C | C | C | I |
| Data protection and DPIA | I | C | C | I | A/R | I |
| Model validation and monitoring | I | A | C | R | C | I |
| Secure build and deployment | I | C | A/R | C | I | I |
| Hardware and cryptographic assurance | I | C | A/R | C | I | C |
| Incident containment and recovery | I | R | A/R | C | C | I |
| Regulatory applicability mapping | I | C | C | C | A/R | C |
| Independent assurance | I | C | C | C | C | A/R |
| Release and exception approval | A for material risk | R | R | C | C | I |

A person or automated agent must not be both the sole implementer and sole approver of a high-impact control. Maintain segregation of duties for key
management, evidence deletion, policy changes, release approval and incident closure.

## 16. Technical requirements and service objectives

Define service objectives from the production workload, risk appetite and customer impact. Do not copy fictional latency or throughput figures into
operational SLOs.

Required measures:

- API and inference: p50/p95/p99 latency, timeout rate, error rate, queue depth, saturation, concurrency and model route.
- RAG: retrieval latency, corpus freshness, citation accuracy, retrieval recall, access-control denial tests and prompt-injection detection.
- zk proof: proving and verification latency percentiles, proof success/failure, verifier throughput, proof age and circuit version.
- PQC: handshake and signature latency, certificate and signature size, CPU/memory, error rate and key-rotation completion.
- Attestation: quote age, nonce validation, verifier availability, policy mismatch and revocation lookup health.
- CI/CD: build duration, artifact provenance, test completion, vulnerability age, policy decision latency and deployment health.
- Incident operations: time to detect, contain, recover and independently review; false-positive and false-negative rates.

Latency thresholds must have an accountable owner, workload-specific baseline, percentile definition, sampling window, alert hysteresis, error budget
and documented consequence. A single p99 value without population, sample count, time window and source is not an adequate service objective.

For GDPR-governed workloads, add purpose and lawful-basis controls, minimization, retention, data-subject request handling, processor controls, DPIA
assessment, access restrictions, secure logging and transfer assessments where relevant. Do not put raw personal data into public dashboards or broad
evidence exports.

## 17. 2026–2035 implementation roadmap

The roadmap below is a proposed sequence. It is not a regulator-mandated timetable and must be recalibrated against the legal entity's obligations,
vendor readiness, risk assessment and changing standards.

| Period | Priority outcomes | Acceptance evidence |
|---|---|---|
| 2026 Q4 | Separate simulated and observed data; repair documentation lint; reconcile monitor/runbook claims; baseline crypto inventory; map current CI workflows | Clean markdown/text lint; monitor regression tests; provenance labels; repository evidence register |
| 2027 H1 | Build typed evidence contracts; version telemetry schemas; define production attestation and S3 integration interfaces; harden action/PR policies | Schema tests; threat model; signed test manifest; access and retention design |
| 2027 H2 | Pilot OSCAL 1.2.3 migration; deploy pinned OPA bundles; prepare for MAS AI Risk Management Guidelines taking effect 7 Oct 2027 where applicable | Validated converted artifacts; policy test suite; supervisory mapping reviewed by legal/compliance |
| 2028 | Complete AI Act high-risk readiness according to actual system classification and phased dates; test hybrid PQC handshakes/signatures; build independent model/proof validation | Technical documentation; risk-management evidence; hybrid interoperability and performance report |
| 2029 | Expand production telemetry, incident automation, access and privacy controls; independently red-team RAG/agent and proof pipelines | Operational assurance; red-team closure; incident tabletop and recovery records |
| 2030 | Prioritize long-lived confidentiality and high-value signature migration; deprecate vulnerable paths according to final NIST and sector-specific schedules | Approved migration milestones; algorithm allowlist; key lifecycle and archive validation |
| 2031–2032 | Expand PQC deployment and independent attestations; automate evidence export and regulator-facing reconciliation | Production measurement evidence; external assurance; export-chain validation |
| 2033–2035 | Complete approved crypto-transition milestones; review system autonomy boundaries and long-horizon controls; retest disaster recovery and records migration | No unapproved classical-only path where policy forbids it; signed exception register; tested recovery and retention evidence |

### 17.1 Release gates

A production release must be blocked if required evidence is missing, stale, unsigned, schema-invalid, unverified or mismatched to the artifact
digest. The minimum promotion bundle includes source commit, review approvals, unit and integration test results, static analysis, dependency and
secret scans, SBOM, build provenance, image signature, vulnerability disposition, policy evaluation, assessment evidence, attestation verdict,
rollback plan and accountable release approval.

### 17.2 Immediate work package sequence

1. Resolve the observed README and PQC addendum lint errors and verify the resulting Actions run.
2. Update the monitoring register and runbook so their B-03 descriptions match the local-simulation code.
3. Move OSCAL migration to a dedicated branch and validate official v1.2.3 schemas before changing the version label.
4. Add frontend unit and browser tests with simulated-data and missing-evidence invariants.
5.  Define production connector acceptance tests for S3, hardware attestation, proof services and deployment providers before upgrading their status
  from TARGET STATE.

## 18. Daily dossier and artifact structure

Use one canonical daily package, one schema of record, one evidence manifest and audience-specific views derived from that package. Do not author
metric values independently in the board report, regulator annex and dashboard.

Recommended repository structure:

    /
      GIEN_Daily_Dossier_YYYY-MM-DD.md
      GIEN_Daily_Dossier_YYYY-MM-DD.json
      evidence/
        YYYY-MM-DD/
          manifest.json
          source-index.json
          hashes.txt
      docs/
        architecture/
        regulatory/
        runbooks/
        data-dictionaries/
        schemas/
      compliance/
        crosswalk.yaml
        oscal/
        opa/
      tests/
        unit/
        integration/
        e2e/
      gien-platform/
        src/
        tests/
        public/

No report is issued for a 24-hour window until the window closes at 09:00 UTC. If the dispatcher runs late, state the actual generation time
separately. If a data source is missing, mark that field NOT EVIDENCED. If the window is not yet closed, do not produce a sealed daily dossier.

## 19. Submission-readiness checklist

- [ ] Correct legal entity, product, territory, system role and intended-purpose scope.
- [ ] Applicable laws and standards confirmed by legal/compliance owner.
- [ ] All fictional GIEN references tagged or placed in a separate simulation annex.
- [ ] All metric values labeled SIMULATED or OBSERVED with provenance.
- [ ] Control owners, evidence owners and independent reviewers identified.
- [ ] Current model, data, policy, code and deployment versions recorded.
- [ ] SSP and Assessment Results schema validated and semantically reviewed.
- [ ] Evidence freshness, digest, signature and retention metadata verified.
- [ ] Privacy, security, third-party and incident obligations assessed.
- [ ] Open findings, compensating controls, due dates and residual risks disclosed.
- [ ] Exports preserve watermarks, source citations and manifest information.
- [ ] No language implies certification, regulator approval or compliance without supporting evidence.

## 20. Source register

Primary-source references consulted for this edition:

- NIST FIPS 203, ML-KEM: [official source](https://csrc.nist.gov/pubs/fips/203/final)
- NIST FIPS 204, ML-DSA: [official source](https://csrc.nist.gov/pubs/fips/204/final)
- NIST FIPS 205, SLH-DSA: [official source](https://csrc.nist.gov/pubs/fips/205/final)
- NIST IR 8547, final transition report (27 Oct 2026): [official source](https://csrc.nist.gov/pubs/ir/8547/final)
- NIST CSWP 39 update 1, crypto-agility (29 Jun 2026): [official source](https://csrc.nist.gov/pubs/cswp/39/upd1/final)
- NIST IR 8610, additional digital-signature process (14 May 2026): [official source](https://csrc.nist.gov/pubs/ir/8610/final)
- NIST SP 800-227, KEM recommendations (18 Sep 2025): [official source](https://csrc.nist.gov/pubs/sp/800/227/final)
- NIST OSCAL releases: [official source](https://github.com/usnistgov/OSCAL/releases)
- EU AI Act consolidated text as at 27 July 2026: [official source](https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng)
- DORA, Regulation (EU) 2022/2554: [official source](https://eur-lex.europa.eu/eli/reg/2022/2554/oj)
- NIS2, Directive (EU) 2022/2555: [official source](https://eur-lex.europa.eu/eli/dir/2022/2555/oj)
- GDPR, Regulation (EU) 2016/679: [official source](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
- NIST AI RMF 1.0: [official source](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-ai-rmf-10)
-  NIST AI 600-1: [official
  source](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)
- ISO/IEC 42001:2023: [official source](https://www.iso.org/standard/42001.html)
- Federal Reserve SR 26-2 (17 Apr 2026): [official source](https://www.federalreserve.gov/supervisionreg/srletters/SR2602.htm)
-  MAS AI Risk Management Guidelines for Financial Institutions: [official
  source](https://www.mas.gov.sg/regulation/guidelines/guidelines-on-artificial-intelligence-risk-management-for-financial-institutions)
- MAS FEAT Principles: [official source](https://www.mas.gov.sg/publications/monographs-or-information-paper/2018/feat)
- HKMA Fintech 2030: [official source](https://www.hkma.gov.hk/eng/key-functions/international-financial-centre/fintech/)
- FCA Consumer Duty: [official source](https://www.fca.org.uk/firms/consumer-duty/about)
- FCA SM&CR: [official source](https://www.fca.org.uk/firms/senior-managers-certification-regime)
-  SEC electronic recordkeeping amendments: [official
  source](https://www.sec.gov/investment/amendments-electronic-recordkeeping-requirements-broker-dealers)

</content>

*End of report. The GIEN universe and its metrics remain fictional; real-world obligations must be assessed against the regulated entity and actual
evidence.*
