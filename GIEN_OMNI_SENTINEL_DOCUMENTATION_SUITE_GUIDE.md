# GIEN and Omni-Sentinel Regulator-Ready Documentation Suite
Design Guidelines and Prompt-Engineering Questionnaire

| Field | Value |
| --- | --- |
| Document ID | OMNI-DOC-SUITE-001 |
| Work package | WP-141 |
| Edition | 1.0, 2026-12-04 |
| Status | NORMATIVE GUIDE, CLASS_1, PUBLIC-SIM |
| Companion register | OMNI-REG-MON-001 (WP-137) |
| Owner | GIEN Supervisory Automation Cell (fictional) |

> Fictional simulation notice. GIEN, Omni-Sentinel, Sentinel v2.4,
> Protocol SGR-028, CFE-1.0, the GIEN treaties, and every index,
> threshold, and metric in this suite are fictional simulated
> constructs with placeholder values. Real regulations named here
> (EU AI Act, DORA, NIST AI RMF and AI 600-1, ISO/IEC 42001,
> Basel III/IV, SR 11-7, SR 26-2, NIS2, GDPR, FCRA/ECOA, MAS/HKMA
> FEAT, FCA SMCR and Consumer Duty, HKMA Fintech 2030 AI2, SEC Rule
> 17a-4, ANSM) are cited for mapping context only. No endorsement,
> no legal advice, and no claim of compliance with any real
> framework is made or implied.

## 1. Purpose and scope

This guide finalizes the design of the four-part GIEN and
Omni-Sentinel documentation suite and the questionnaire used to
configure an AI assistant that generates it:

1. The monitoring and alerting runbook (configuration of record:
   OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md, WP-137).
2. The 2026-2035 implementation roadmap, architecture, and
   regulator-ready technical and governance report, including the
   React/TypeScript/Vite dashboard suite.
3. The daily 24-hour DevSecOps and AI governance dossier template
   (window ending 09:00 UTC).
4. The separation, depth, format, and audience decisions that bind
   parts 1 to 3 together.

Sections 2 to 5 are the design guidelines. Section 6 is the
questionnaire. Section 7 maps existing assets and follow-ups.

## 2. Audience segmentation and layered structure

### 2.1 Audience segments

| Segment | Primary need | Evidence depth |
| --- | --- | --- |
| A1 supervisory financial regulators and auditors | control-to-requirement traceability, accountability, model risk, operational resilience, record retention | every claim cites a control ID and a requirement reference |
| A2 internal boards and executive committees | decision-oriented posture, deltas, risk acceptance | summary metrics with trend arrows, exceptions only |
| A3 engineering and DevSecOps teams | runnable patterns, configuration, CI gates | code, parameter sets, runbook steps |

### 2.2 Layered package (recommended)

Use a three-layer package with stable cross-reference IDs so any
claim can be traced across layers:

- Layer 1, executive summary: one to two pages, decision-oriented,
  with a compact metrics strip.
- Layer 2, regulator evidence annex: control matrices, evidence
  records (EV-nnn), retention statements, accountability mapping.
- Layer 3, engineering appendix: architecture, code patterns,
  cryptographic parameter sets, CI wiring.

Every layer references the same evidence IDs; no layer invents its
own numbers. The daily dossier is the primary evidence feed for
layers 1 and 2.

### 2.3 Executive summary depth

Four options: (a) high-level posture, (b) decision-oriented,
(c) metrics-heavy, (d) combined. Recommendation: (b) decision-
oriented, with a metrics strip of at most eight headline indices
(for example G-SRI, S_sys, p(doom), DI, TEE density, GitOps ratio,
Panels replay result, alert level). A metrics-heavy summary is
reserved for the annual compendium; a high-level posture alone is
insufficient for accountability because it hides exceptions.

## 3. Separating fictional constructs from real frameworks

### 3.1 Presentation modes

| Mode | Description | Compliance clarity | Developer usability | Auditability |
| --- | --- | --- | --- | --- |
| O1 strict separation | fictional content only in appendices; main body cites real frameworks only | highest for filings that must contain zero fictional content | lowest, constant cross-jumping | high, but mapping burden sits with the reader |
| O2 integrated with explicit FICTIONAL tags and mapping tables | fictional controls appear inline, each tagged, with one mapping table to real frameworks | high, provenance is explicit | highest, one narrative | highest, tags plus table make every claim checkable |
| O3 lightly labeled | high-level disclaimers only, minimal inline tagging | lowest, fictional and real bleed together | high | lowest, not acceptable for regulator-facing output |

Recommendation: O2 for the whole suite. O1 only when a specific
filing must carry no fictional content at all, in which case the
fictional annex is bound separately. O3 is permitted only for
internal engineering notes that never reach a supervisor.

### 3.2 Labeling grammar and design rules

1. Every fictional named construct carries a [FICTIONAL] tag on
   first use per document: GIEN, Omni-Sentinel, Sentinel v2.4,
   CFE-1.0, Protocol SGR-028, the GIEN treaties, EAIP, and all
   indices (S_sys, G-SRI, C-SRI, CGR-I, CCR-I, G-SRI-VII, A-SRI,
   P-SRI, p(doom), p(doom)_kernel, delta_drift, delta_OSCAL).
2. Real frameworks are cited verbatim with official identifiers,
   for example Regulation (EU) 2024/1689 (EU AI Act) and
   Regulation (EU) 2022/2554 (DORA, applicable since
   17 January 2025). Quoted regulatory text is never altered.
3. Mapping tables are labeled "illustrative mapping, not legal
   advice"; they map fictional control IDs to real requirement
   references and never assert compliance or endorsement.
4. All metrics are clearly marked placeholders or simulated values;
   no output claims a live measurement. Unobserved windows are
   never fabricated.
5. Cryptographic hashes are 0x-prefixed and exactly 64 lowercase
   hex characters; any other length is a defect.
6. Provenance column rule: any table mixing simulated and real
   content carries a Provenance column with values SIMULATED or
   REAL-CITATION.
7. American English throughout the suite; spelling is frozen at
   generation time.
8. One disclaimer per artifact, plus the per-table provenance
   rule; disclaimers are never removed by later edits.

## 4. Technical depth guidance

### 4.1 React/TypeScript/Vite governance dashboard

| Level | Content | Use when |
| --- | --- | --- |
| D1 conceptual patterns | component responsibilities, data flow, no code | board and regulator layers |
| D2 working samples | typed components with fixture imports and test hooks | recommended default for the suite |
| D3 production-ready | full CI-gated implementation details | engineering appendix, CI-gated components only |

Recommendation: D2 as the default. Required patterns: typed
evidence contracts with root_recomputable flags, sealed fixture
modules per dossier window, a BriefingViewer with evidence
drawer, systemic-risk telemetry series rendering, a
VoiceCommander-style emergency-stop interface with a two-step
arm/confirm flow, and an OSCAL/OPA policy status panel. D3 is
reserved for components that a CI gate actually enforces.

### 4.2 Post-quantum cryptography

Real standardization status (REAL-CITATION): NIST finalized
FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) in
August 2024. A Falcon-based signature standard (FN-DSA) remains
in draft. Migration guidance favors hybrid key establishment
during transition and crypto-agility in protocol design.

Depth by layer: boards get a risk note; the regulator annex gets
control-level statements (algorithm, parameter set, retention
and integrity implications); the engineering appendix gets
parameter sets (ML-KEM-768/1024, ML-DSA-65/87,
SLH-DSA-SHA2-128s/192s), hybrid TLS and HSM/key-management
guidance, and a migration wave plan. Recommendation: moderate
depth in the main body with FIPS 203/204/205 references, full
treatment only in the engineering appendix.

### 4.3 zkML, OSCAL/OPA/Rego

Keep zero-knowledge compliance content at pattern level in
regulator-facing layers (what is proven, freshness, liveness,
fairness) and reserve proof-system internals for the
engineering appendix. Compliance-as-code content shows one
worked OSCAL 1.2.3 mapping and one Rego policy example, not a
full policy corpus.

## 5. Daily dossier design (window ending 09:00 UTC)

### 5.1 Canonical structure mapped to regulator concerns

The canonical dossier keeps its established section order (header
block and dashboard checklist, corpus index, perturbations and
drills, PQC signature blocks, submission readiness certificate,
transmission manifest) and maps to five regulator concerns:

- Governance accountability: alert level, college votes,
  invariants, accountability owners per exception.
- Model risk: index family (S_sys, G-SRI, C-SRI, CGR-I, CCR-I,
  G-SRI-VII, A-SRI, P-SRI, p(doom), p(doom)_kernel, delta_drift,
  delta_OSCAL) with deltas and threshold states.
- Operational resilience: TEE/RTEE/TPM/vTPM attestation, GitOps
  posture, Panels 13-15 replay outcomes, kill-switch drills.
- Record retention: WORM ledger roots, Object Lock state,
  signature blocks, transmission manifest.
- Traceability: control-to-requirement matrix IDs, OSCAL diffs,
  evidence quote age.

### 5.2 Format options and trade-offs

| Option | Compliance clarity | Developer usability | Auditability |
| --- | --- | --- | --- |
| F1 Markdown/JSON template only | high, structure is fixed | highest, cheap to fill | medium, empty of evidence until populated |
| F2 fully populated simulated dossier | high for that window | lower, regenerated daily | highest, evidence present per window |
| F3 both (template plus populated dossier) | highest | highest | highest, template is the schema of record and the dossier is the instance |
| F4 PDF/Word export | high for filing | low for engineers | high but static |
| F5 dashboard-only | low as a record | high | low, state is mutable |
| F6 hybrid (canonical Markdown plus JSON record plus PDF summary) | highest | high | highest |

Recommendation: F3 for generation, F6 for retention. The
machine-readable JSON record and the human-readable PDF summary
are derived from the canonical Markdown, never authored
separately.

### 5.3 Retention and integrity model

- Every dossier window produces a signed manifest: the frozen
  Merkle root (0x-prefixed, exactly 64 lowercase hex), PQC
  signature blocks (ML-DSA-87, Falcon-1024, SLH-DSA), and the
  artefact list.
- Records land in immutable storage with Object Lock in
  compliance mode (the pqc_worm_logger loop, WP-137 B-03).
- Retention periods follow a SEC Rule 17a-4-style schedule,
  applied fictionally and labeled as such.
- Daily manifests chain-link: each root commits to the prior
  root, so tampering is detectable across windows.

### 5.4 Placeholder policy

Every numeric value in a simulated dossier is a placeholder and
the dossier says so in its header block. A populated dossier for
a window is only produced after that window closes at 09:00 UTC;
partial-window values are never published.

## 6. Prompt-engineering questionnaire

Answer each question before generating any part of the suite.
Defaults are marked. Each option lists its effect on compliance
clarity, developer usability, and auditability.

### Q1 Primary audience and layering

- Options: A1 regulators only; A2 board only; A3 engineering
  only; layered A1+A2+A3 (default).
- Effect: single-audience outputs are shorter but lose
  traceability across roles; the layered default adds the
  executive summary and evidence annex while keeping one
  evidence ID space, which raises compliance clarity and
  auditability at a modest length cost.

### Q2 Fictional and real separation mode

- Options: O1 strict separation; O2 integrated with
  [FICTIONAL] tags and mapping tables (default); O3 lightly
  labeled.
- Effect: see the table in section 3.1. O2 is the least-risk
  supervisor-facing choice: explicit tags prevent fictional
  constructs from being mistaken for real obligations, and the
  mapping table keeps the audit trail in one place.

### Q3 Dashboard content depth

- Options: D1 conceptual; D2 working samples (default); D3
  production-ready.
- Effect: D1 maximizes readability for A1/A2 but leaves
  engineers without anchors; D2 balances clarity and usability;
  D3 raises developer usability most but expands the review
  surface and must be CI-gated to preserve auditability.

### Q4 Post-quantum content depth

- Options: P1 brief risk note; P2 moderate with FIPS 203/204/205
  references (default); P3 full treatment with parameter sets,
  hybrid migration, and HSM guidance.
- Effect: P2 keeps the regulator annex readable while naming
  real standards; P3 belongs only in the engineering appendix.
  Naming real standards without parameter detail preserves
  compliance clarity without pretending depth that is not
  evidenced.

### Q5 Daily dossier format

- Options: F1 template only; F2 populated only; F3 both
  (default); F4 PDF/Word; F5 dashboard; F6 hybrid retention
  view.
- Effect: F3 plus F6 (section 5.2) maximizes auditability
  because the schema of record and the populated instance both
  exist and are derived from one source.

### Q6 Evidence density and traceability

- Options: T1 narrative only; T2 control IDs with requirement
  references (default); T3 full evidence packets per claim
  (hashes, signatures, quotes).
- Effect: T2 is the auditability sweet spot; T3 is reserved for
  the regulator annex and daily dossier, where the signature
  blocks already exist.

### Q7 Runbook scope

- Options: R1 reference the register of record (default,
  WP-137); R2 full step-by-step remediation playbooks per loop
  as a follow-up work package.
- Effect: R1 avoids duplication and keeps one configuration
  source; R2 adds operator usability and is queued as a
  follow-up.

### Q8 Export and retention

- Options: E1 repository only; E2 repository plus immutable
  store with signed manifests (default); E3 plus regulator
  submission package (tagged title, abstract, content).
- Effect: E2 adds tamper evidence; E3 adds the submission view
  and should reuse the same manifest, not a parallel one.

## 7. Suite map, cross-references, and follow-ups

- Monitoring and alerting runbook: configuration of record is
  OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md (WP-137,
  OMNI-REG-MON-001). Follow-up: step-by-step remediation
  playbooks per loop (Q7 R2).
- Roadmap and architecture report: existing assets cover the
  2026-2035 span (Federated_AI_Supervisory_Control_Plane_Blueprint_2026-2035.md,
  GIEN_Platform_Feature_Implementation_Plan_2026-10-28.md, webapp
  design editions, and the PQC rotation draft under egrc/).
  Follow-up: a PQC standards addendum and a consolidated
  regulator-ready report edition that applies this guide.
- Daily dossier: the canonical format is already in production
  (dossiers 300 through 338). The narrative template pack
  landed with WP-149
  (GIEN_DAILY_DOSSIER_TEMPLATE_PACK.md); the machine-readable
  artifacts land with WP-146:
  templates/gien_daily_dossier_template.md (fill-in template),
  templates/gien_daily_dossier_schema.json (executable
  Draft-07 record schema), and
  templates/gien_daily_dossier_signed_manifest.json (signed
  manifest template). Together they resolve the Q5/Q8
  follow-up. WP-150 wires the schema into CI and the
  governance-check gate: tools/validate_gien_dossiers.py
  discovers produced dossier records and validates them against
  the Draft-07 schema of record (make gien-dossier-validate,
  wired into governance-check and the Governance Artifacts CI
  workflow). Follow-up: switch the CI gate to
  --require-records once the first produced dossier ships a
  JSON record.
- Cross-jurisdictional tooling: real-framework mappings live in
  the compliance crosswalk assets; the fictional treaty register
  stays in a separate annex per section 3 rules.

## 8. Verification and change control

- One work package per PR; branches start fresh from main.
- The racing duplicate guard runs before any dossier work.
- This guide is updated by the work package that changes a
  suite-level decision.
- Racing note 2026-12-04: PRs #308, #309, #315 and #316 were
  open at dispatch and remain untouched; WP-138 and WP-140 are
  claimed by #315 and #316, so this work package took WP-141.

*All telemetry, indices, thresholds and identifiers in this guide
that describe GIEN or Omni-Sentinel are fictional simulated data
from the governance-simulation universe, provided as placeholders.
Real regulatory citations are provided for mapping context only,
with no implication of compliance or endorsement.*
