# Omni-Sentinel Platform Features and Implementation Plan

Document ID: OMNI-PLAN-OSA-001 (Edition 1) | WP-157 | 2026-12-07
Status: delivered to main as a repository document; subordinate to the WP-083 Edition 3 design
authority, the WP-072 execution layer, the WP-137 monitoring register (OMNI-REG-MON-001),
the WP-145 monitoring runbook (OMNI-DRB-MON-001), and the WP-153 backbone plan Edition 2.
Baseline of record: GIEN-DOSSIER-2026-341 (root 0xccef793425c4c1116f39125da0149a5ca5b87251987dcc2a765e0a8448704772).

*All indices, drill outcomes, attestations and dashboard values referenced in this document are fictional simulated outputs of the GIEN governance simulation; real-world frameworks (EU AI Act, DORA, NIST AI RMF, ISO/IEC 42001, GDPR, ANSM) are cited as references only and confer no certification.*

## Purpose and scope

This document answers three requests in one place: (1) a clarified, consolidated summary of
all continuous monitoring and alerting tasks with purposes, configurations, frequencies,
telemetry sources and post-update behaviors; (2) a structured breakdown and prioritization of
Omni-Sentinel dashboard and governance features by domain with an implementation order and
dependency map; and (3) an implementation and architectural plan for the full feature set,
including component decomposition, data models, integration guidance and the 2026-2035
governance roadmap. Parts I and II summarize and point; the register and runbook remain the
operational documents of record and are not replaced here.

## Part I: Continuous monitoring and alerting tasks, consolidated summary

The register OMNI-REG-MON-001 defines 18 loops in three classes; the runbook OMNI-DRB-MON-001
defines the DETECT-TRIAGE-CONTAIN-REMEDIATE-VERIFY-REVIEW lifecycle and the L0-L3 fail-closed
ladder (L0 log, L1 warn, L2 block merge, L3 page operator and freeze). The consolidated matrix:

### Class A: platform and repository loops

| Loop | Purpose | Configuration and frequency | Telemetry sources | Post-update behavior and remediation |
| --- | --- | --- | --- | --- |
| A-01 dispatcher watch | Ensure the 09:00 UTC dossier dispatch fires | scheduled_tasks ee980045, cron `30 15 * * * Asia/Rangoon` | scheduled_tasks status, main HEAD | On miss, the day net delivers; log L1, never fabricate pre-close |
| A-02 safety-net chain | Guarantee one net per window | one-time nets at 11:00 UTC, max 5 active slots | scheduled_tasks.list | Create next net directly when a fire session cannot; completed nets are terminal, never revived |
| A-03 trust gates | Release-gate CI parses and runs | workflow on main; wiring gated on open PR #286 | Actions runs, workflow YAML | L2 block merge until repaired; quote-parsing lesson recorded |
| A-04 pre-commit / OPA bootstrap | Policy engine present before gates | bootstrap with pinned OPA; lever L-Q2027-Q1-01 | CI logs, OPA version check | L2 block; retry then fail-closed on checksum mismatch |
| A-05 deploy health | Vite build and deploy sanity | CI build smoke per PR | Actions, Netlify status (owned by PR #166) | L1 warn, L2 block on repeated failure; never merge on red |
| A-06 branch hygiene / racing guard | One canonical delivery per window, no fabricated dossiers | per-turn duplicate guard; pre-window-close merge-timestamp check | open PR list, commit timestamps | Flag pre-close filings per runbook A-06; never merge, delete or re-deliver |
| A-07 Knowledge loop | Durable cross-turn memory | unique-anchor edit plus grep verify | /knowledge/projects | Re-apply once on failure; never duplicate anchors |

### Class B: simulated supervision loops (fictional telemetry)

| Loop | Purpose | Configuration and frequency | Telemetry sources | Post-update behavior and remediation |
| --- | --- | --- | --- | --- |
| B-01 index family | Track G-SRI 23.9, S_sys 0.156, C-SRI 14.3, G-SRI-VII 26.5, A-SRI 17.5, P-SRI 12.8, CGR-I 17.3, CCR-I 15.9, p(doom) 0.05 percent held | per-window sample against dossier-341 baselines | dossier record, simulator T1-T6 | band breach L1; two-window trend L2 review |
| B-02 TEE / TPM PCR_MATCH | Attestation integrity, 52 of 52 nodes at 99.7 percent | expected PCR digest set per node class; transient window 5 min | attestation quotes, PCR_MATCH booleans | transient L0; persistent mismatch L3 freeze node class |
| B-03 pqc_worm_logger verification | Evidence integrity chain | TARGET STATE: S3 Object Lock compliance mode, chain-linked 0x 64-hex roots, PQC-signed manifests. CURRENT STATE: the on-main logger is a LOCAL SIMULATION ONLY (SHA-384 batch digest plus demo HMAC; no Object Lock, no Merkle-DAG, no FIPS signing);
an offline-tested S3 Object Lock reference adapter exists in unmerged open PR #243 (untouched) | logger output, bucket retention reports | digest mismatch L3 fail-closed; retention lapse L2 |
| B-04 zkML | Proof pipeline health 99.5 percent, p99 3.4 s, Stage C day 40 | per-window health sample | proof telemetry, DI 0.933 | below floor L1; Stage slippage L2 review |
| B-05 Panels 13-15 replay determinism | 1,522 checks bit-identical REPLAY-RB-2026-341 | per-window deterministic replay | replay logs | any diff L3 (non-determinism is a containment-adjacent finding) |
| B-06 ASA drift / kill-switch | drift +0.01 sigma; kill-switch 5 of 5 median 1.6 s | drill cadence per weekday rules | drill records | median above 2.0 s L2; failed arm-confirm L3 |
| B-07 OSCAL / OPA crosswalk | Delta_OSCAL 0 at rev 1165 | per-window diff | crosswalk artifacts | drift L2 block until reconciled |
| B-08 ZTAI-02 | 54th closed window at 100 percent | per-window check | zero-trust posture records | any exception L2 |
| B-09 GitOps | 219 of 219 reconciled | per-window reconciliation | cluster state | drift L1; drift plus waiver lapse L2 |
| B-10 Omega-GAR | CESI 0.567, UCSI 0.737, UCI 0.763, CDS 0.097, Infinity Pillar 99 percent | slow-frequency panel, weekly trend | dossier aggregates | trend breach L1 review at college |
| B-11 evidence freshness | quote age 12 h at seal | per-window freshness check | evidence registry | stale L1; stale at seal L2 |

### Class C: delivery assurance loops

| Loop | Purpose | Configuration and frequency | Telemetry sources | Post-update behavior and remediation |
| --- | --- | --- | --- | --- |
| C-01 four-channel duplicate guard | Each dossier exactly once on GitHub, Drive, Notion, Knowledge | per verification turn | all channels | repair only what the guard proves missing; never duplicate |
| C-02 WP ledger | One WP per PR, no double claims | per turn open-PR scan | PR titles | next free number only after re-verification |
| C-03 neutrality guard | Neutral and racing PRs untouched | per turn | PR list | note only; no merge, no close, no branch delete |

## Part II: Feature breakdown and prioritization by domain

Priorities: P0 security and correctness gates, P1 regulator-facing core, P2 efficiency and
polish. The implementation order S0-S6 respects the WP-072 dependency-landing sequence and the
open neutral PRs that own blocked work.

| # | Domain | Component | Purpose | Priority | Depends on |
| --- | --- | --- | --- | --- | --- |
| S0 | platform | Trust gates e2e wiring | CI gates parse and run end-to-end | P0 | PR #286 (open, untouched) |
| S0 | platform | Deploy health repair | Netlify deploy evidence trustworthy | P0 | PR #166 (open, untouched) |
| S1 | risk telemetry | DORARiskMonitor widgets | DORA-aligned ICT risk panels per new risk contract | P1 | S0; contract module below |
| S1 | risk telemetry | SystemicRiskTelemetry extension | 12-index family plus Omega-GAR slow panel with evidence drawers | P1 | existing page, dossier baselines |
| S1 | risk telemetry | FairnessHeatmap and ParityDashboard | Disparate Impact Ratio against the 0.800 fair-lending floor | P1 | D3 landing |
| S2 | compliance | ComplianceRegulatoryMatrixPage | cross-jurisdiction matrix with OSCAL export and validation | P1 | crosswalk v2 lever |
| S2 | compliance | ComplianceHeatmapToggle | control-coverage heat view with per-cell evidence links | P2 | S2 matrix page |
| S2 | compliance | ComplianceChatbot | RAG answers with provenance and trust tiers, no ungrounded claims | P2 | RAG contract v1.0.0; session store decision |
| S3 | PromptArchitect | safety linting and versioning | prompt construction, diff, approval workflow | P1 | PEQ (GIEN-PEQ-001) mapping |
| S3 | PromptArchitect | regulator export | Annex IV-shaped prompt evidence export | P2 | S2 export path |
| S4 | governance | StakeholderImpactMatrix | audience-by-decision impact and echo tracking | P2 | communication playbook assets |
| S4 | governance | GovernanceStacks health | Sentinel v2.4, Omni-Sentinel v4.0, control plane, zkML, PQC, TEE posture | P1 | B-loops telemetry |
| S4 | governance | EAIP protocol module | Enterprise AI Agent Interoperability Protocol contract and conformance checks | P2 | API schema of record |
| S4 | governance | Navigating the Frontier and Enterprise AI Governance reports | long-form regulator and board report templates | P2 | export utilities |
| S5 | UI/UX and accessibility | VoiceCommander hardening | closed grammar, arm-confirm e-stop, typed fallback | P1 | existing page |
| S5 | UI/UX and accessibility | theme, toasts, search, WCAG 2.2 AA audit | consistent accessible shell | P2 | component catalog |
| S5 | UI/UX and accessibility | Vico mobile companion viewer | iOS read-only supervisory brief charts (planning) | P3 | dossier JSON record schema |

Rationale: S0 unblocks every gate-dependent phase; S1 and S2 are the regulator-facing core the
EU AI Act Annex IV and DORA evidence paths need; S3 hardens the prompt supply chain that feeds
the dashboards; S4 packages governance narratives; S5 is the accessibility and device shell.

## Part III: Implementation and architectural plan

### Architecture layering

1. Telemetry ingestion: window-scoped simulated samples (T1-T6 simulator, dossier records).
2. Contract layer: typed, pure-evaluator modules per domain, following the RAG contract
   v1.0.0 pattern (schema of record, threshold evaluators, fixture replay, audit envelope).
3. Policy layer: OPA/Rego deny-by-default release gates; bundles versioned with dossiers.
4. Render layer: React 18 SPA, Recharts for interactive time series with GREEN/AMBER/RED
   bands, D3 for compliance-grade heatmaps and timelines, react-diff-viewer for OSCAL diffs.
5. Evidence and export layer: WORM event envelope (feature-5 fields, deterministic chain-hash
   stand-in), CSV/JSON/PDF exports, signed manifests with chain-linked roots.

### Component decomposition

- DORARiskMonitor: DoraRiskSample event (ict_risk_id, asset_class, residual_risk, register_ref,
  test_outcome, window_id), evaluators for register completeness and test recency, panel with
  per-obligation cards and evidence drawers, CSV/JSON export.
- ComplianceRegulatoryMatrixPage: regime list (17 regimes incl. ANSM vertical), control rows,
  per-cell status from OPA evaluation, OSCAL export and re-validation, dossier export.
- ComplianceChatbot: retrieval over the dossier corpus only, citation-first answers, trust-tier
  badge, refusal on missing provenance, transcript retained only under the session-store policy.
- PromptArchitect: prompt record (version, lint result, approver role, PEQ answers), diff view,
  four-eyes approval gate, export to the evidence envelope.
- EAIP module: agent capability descriptor, message contract, conformance test kit, registry.
- Governance dashboards: reuse the sealed dossier baselines as the single data source; no
  dashboard may invent values outside the current dossier.

### Data models and integration guidance

- Firebase: flagged as a posture change against the zero-runtime-dependency Node 20 API
  (WP-089). If adopted, scope it to Firebase Auth plus a Firestore session store for
  ComplianceChatbot transcripts in enterprise mode, accessed through an adapter behind the
  API, mirrored into the WORM envelope, and approved by an ADR. It must never become the
  evidence store of record.
- OPA/Rego: keep deny-by-default; every band transition, stop, export and access decision
  emits an audit event; the OPA pin-fill lever L-Q2027-Q1-01 stays on the queue.
- OSCAL: the repository crosswalk is OSCAL 1.1.2 today. The queued crosswalk v2 lever upgrades
  authoring and validation to OSCAL 1.2.3 with dual validation during transition; exports
  produce component-definition and assessment-results documents validated against the
  published 1.2.3 schemas plus repository OPA checks.
- Recharts: web time-series panels; Vico: the iOS companion viewer only; both render
  simulation data and must carry the simulation badge.
- Evidence: SEC 17a-4-style fictional retention applies to exports; production Object Lock
  remains target state until the reference adapter lands and is reviewed.

### Framework alignment

| Framework | Citation basis | Where the platform maps |
| --- | --- | --- |
| EU AI Act | Regulation (EU) 2024/1689 (REAL-CITATION, EUR-Lex validated) | Arts. 15/17/22/35/51, Annex IV evidence templates; 2 Aug 2027 Art. 6(1) milestone in the rollout |
| DORA | Regulation (EU) 2022/2554 (REAL-CITATION, EUR-Lex validated) | DORARiskMonitor, ICT risk register, resilience testing evidence |
| NIST AI RMF | NIST AI RMF 1.0 and AI 600-1 | measure and manage functions mapped to loop telemetry |
| ISO/IEC 42001 | management-system clauses | governance reporting templates |
| GDPR | Regulation (EU) 2016/679 | PETs, retention controls, Arts. 22/30/35 reporting |
| ANSM | French health-AI vertical | 17th regime overlay, activation predicate medical-device-adjacent |

### 2026-2035 roadmap

- Q4 2026 to Q4 2027: one lever per quarter per the Edition 2 backbone plan (OPA pin-fill,
  crosswalk v2 to OSCAL 1.2.3, watermark coverage, e2e EGRC wiring after #286).
- 2027 to 2030: S1-S3 build-out; EAIP v1 conformance; PQC migration waves 2-3 (vkFMv4
  quorum lock, hybrid TLS plus PQC HSM).
- 2030 to 2035: wave 4 classical removal; zk-verifiable amendment protocol groundwork;
  intergenerational ledger rollover preparation anchored to the final 2035 root.
- 2035 to 2100+ (Omega-GAR horizon): per the WP-153 constitutional architecture
  recommendations; long-horizon indices CESI, UCSI, UCI, CDS and the Infinity Pillar.

### Acceptance criteria

- Every new panel derives from the dossier of record and shows the simulation badge.
- Every new contract module ships fixture replay with at least one fail-closed case.
- OSCAL 1.2.3 export validates against published schemas before the matrix page ships.
- No unobserved window is ever rendered; pre-close detections are flagged, not repaired away.

Cross-references: OMNI-REG-MON-001 (register), OMNI-DRB-MON-001 (runbook), OMNI-DOC-SUITE-001
(suite guide), OMNI-TPL-DOS-001 (template pack), OMNI-ADD-PQC-001 (PQC addendum),
OMNI-PLAN-CIB-002 (backbone Edition 2), GIEN-WAAG-E3 (Edition 3 design authority).
