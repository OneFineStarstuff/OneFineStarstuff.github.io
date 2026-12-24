# GIEN/Sentinel CI Trust Backbone and Knowledge Backbone — Deep Research, Prioritized Implementation, and Compliance Plan (EU AI Act (EU) 2024/1689 and DORA (EU) 2022/2554 Mapped)

<title>
GIEN/Sentinel CI Trust Backbone and Knowledge Backbone — Implementation and Compliance Plan Mapped to EU AI Act (Regulation (EU) 2024/1689) and DORA (Regulation (EU) 2022/2554) Timelines (WP-137, 2026-12-03)
</title>

<abstract>
Deep research and prioritized implementation and compliance plan for the two structural backbones of the GIEN/Sentinel governance estate: the CI trust backbone (the fail-closed, cryptographically attested promotion pipeline from branch to production) and the knowledge backbone (the regulator-navigable corpus of dossiers, registries, policies, and evidence). The plan maps every backbone capability explicitly against the official timelines and obligations of Regulation (EU) 2024/1689 (EU AI Act) and Regulation (EU) 2022/2554 (DORA), with key dates verified against EUR-Lex: EU AI Act entry into force 2 August 2024; prohibitions and AI literacy duties applicable 2 February 2025; general-purpose AI model obligations, governance and prohibitions-related penalties applicable 2 August 2025; the AI Act general application date of 2 August 2026; specified amended Article 5 provisions and a narrow transition for certain pre-existing synthetic-content systems on 2 December 2026; staged application of Chapter III, Sections 1–3 for Annex III / Article 6(2) systems on 2 December 2027 and Annex I / Article 6(1) systems on 2 August 2028; and a separate outer date of 2 August 2030 for covered high-risk AI systems intended for public authorities. DORA entered into force 16 January 2023 and its substantive obligations have applied since 17 January 2025, including ICT risk management (Articles 5-16), ICT-related incident management, classification and reporting (Articles 17-23), digital operational resilience testing including threat-led penetration testing (Articles 24-27), and ICT third-party risk management including the register of information (Articles 28-30). Reviewed on 15 December 2026, this is a current-state remediation and hardening program: it prioritizes obligations already applicable, then the Annex III milestone, then Annex I product-related high-risk requirements, while preserving separate transitional and public-authority rules. All GIEN/Sentinel operational metrics referenced are simulated placeholders for a fictional governance simulation; the two regulations and their dates are real and cited to EUR-Lex.
</abstract>

<content>

## 1. Executive summary

The GIEN/Sentinel estate runs two structural backbones. The **CI trust backbone** is the promotion pipeline that moves governance artifacts, code, and models from branch to main to production, gated by dossier lineage, PQC signatures, quorum decisions, and compliance-as-code checks. The **knowledge backbone** is the corpus that makes the estate legible to supervisors: daily dossiers, the monitoring and alerting task register, control catalogs, treaty filings, and machine-readable evidence registries.

As of the plan date (2026-12-03), both backbones operate at GREEN EL-1 in the fictional simulation (dossier series 2026-337/338), but four structural gaps were identified by the WP-137 deep research review:

- **Gap A (trust):** CI gates verify integrity (signatures, roots, lineage) but not yet obligation completeness — an EU AI Act Article 17-style quality-management evidence object and a DORA Article 28(3)-style register-of-information entry are not yet mandatory gate inputs.
- **Gap B (knowledge):** The corpus is sealed and chain-linked (Merkle roots, WORM ledger) but not yet obligation-indexed — a supervisor cannot query "show me every artifact that evidences AI Act Article 12 record-keeping."
- **Gap C (cadence):** Monitoring loops run continuously, but the linkage from a runtime alert to the incident-classification fields DORA expects for ICT-related incidents is manual.
- **Gap D (horizon):** The 2 August 2028 milestone for Chapter III, Sections 1–3 requirements applicable to high-risk AI systems under Article 6(1) / Annex I needs a dedicated gate and dossier section.

This plan closes all four gaps in priority order over five quarters (2026-Q4 through 2028-Q1), with acceptance criteria per lever, honoring the estate's operating doctrine: one decision, one quarter, one lever.

## 2. Regulatory timeline mapping (EUR-Lex verified)

### 2.1 EU AI Act — Regulation (EU) 2024/1689

<!-- BEGIN GENERATED EU AI ACT MILESTONE BLOCK -->
**Amended EU AI Act application-date matrix (source-controlled):**

| Date | Milestone | Legal provision | Scope and boundary |
| --- | --- | --- | --- |
| 2 August 2026 | AI Act general application date | Article 113, first paragraph | General application date; individual provisions have earlier or later application dates. |
| 2 December 2026 | Specified amended Article 5 provisions apply | Article 113(3)(a) | Article 5(1), first subparagraph, points (ba) and (bb), and Article 5(1a) and (1b). |
| 2 December 2026 | Transition for certain pre-existing synthetic-content systems | Article 111(4) | Providers of AI systems, including GPAI systems, generating synthetic audio, image, video, or text content and placed on the market before 2 August 2026 must take the necessary steps to comply with Article 50(2). |
| 2 December 2027 | Staged application for Annex III high-risk AI systems | Article 113(3)(c)(i) | Chapter III, Sections 1–3 (except Article 6(5)) for systems classified as high-risk under Article 6(2) and Annex III. |
| 2 August 2028 | Staged application for Annex I product-related high-risk AI systems | Article 113(3)(c)(ii) | Chapter III, Sections 1–3 (except Article 6(5)) for systems classified as high-risk under Article 6(1) and Annex I. |
| 2 August 2030 | Outer date for covered public-authority high-risk AI systems | Article 111(2) | Providers and deployers of high-risk AI systems intended for use by public authorities must take the necessary steps to comply by this date. |

**Interpretation control:** The general application date of 2 August 2026 is not the application date for every high-risk obligation. The Chapter III, Sections 1–3 dates are staged separately for Annex III / Article 6(2) systems and Annex I / Article 6(1) systems. Determine applicability from the system classification, operator role, sector rules, and transitional provisions; this matrix is not a legal opinion.

**Primary sources:**
- [Regulation (EU) 2026/1744 (Digital Omnibus on AI), Official Journal](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng)
- [Consolidated Regulation (EU) 2024/1689 (consolidated text dated 27 July 2026)](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:02024R1689-20260727)
<!-- Source checked: 2026-12-15 -->
<!-- END GENERATED EU AI ACT MILESTONE BLOCK -->

Key provider/deployer obligations the backbones must evidence (Chapter III, Sections 1–3 for Annex III / Article 6(2) systems apply from 2 December 2027; do not infer that this defers obligations already applicable under other chapters):

- Art 9 — risk management system (continuous, iterative, documented)
- Art 10 — data and data governance (training/validation/testing sets, representativeness, bias examination)
- Art 11 + Annex IV — technical documentation, kept up to date, version-controlled
- Art 12 — record-keeping / automatic logging over the lifetime of the system
- Art 13 — transparency and instructions for use
- Art 14 — human oversight, including for deployers
- Art 15 — accuracy, robustness, cybersecurity
- Art 17 — quality management system (provider)
- Art 26 — deployer obligations (use per instructions, monitoring, incident awareness, logs)
- Art 27 — fundamental rights impact assessment (certain deployers)
- Art 43 — conformity assessment
- Art 50 — transparency for certain systems (deep fake, emotion, synthetic content marking)
- Art 72 — post-market monitoring system
- Art 73 — serious incident reporting

### 2.2 DORA — Regulation (EU) 2022/2554

| Date | Milestone | Status at plan date (2026-12-03) |
|---|---|---|
| 2023-01-16 | Entry into force | Passed |
| 2025-01-17 | Substantive application (all chapters) | **LIVE — 23 months in force** |

Key obligations the backbones must evidence:

- Chapter II (Art 5-16) — ICT risk management framework: governance, identification, protection, detection, response, learning; digital operational resilience strategy
- Chapter III (Art 17-23) — ICT-related incident management: classification, detection, reporting (initial/intermediate/final) to competent authorities
- Chapter IV (Art 24-27) — digital operational resilience testing, including threat-led penetration testing (TLPT) at least every 3 years
- Chapter V (Art 28-30) — ICT third-party risk management: register of information (Art 28(3)) covering all contractual arrangements on ICT services; exit strategies for critical providers; oversight framework (Chapter VI) for critical ICT third-party providers

### 2.3 Combined pressure calendar (drives prioritization)

| Window | Regulatory pressure on the backbones |
|---|---|---
| Now - 2027-12 | Keep already-applicable AI Act controls current; complete the Annex III Chapter III Sections 1–3 gate before 2 December 2027; maintain DORA incident classification and register of information (RoI) controls |
| 2027-02 | DORA TLPT cycle-2 window for the estate (3-year cadence from 2024-cycle) |
| 2028-08-02 | Annex I / Article 6(1) high-risk application date for Chapter III Sections 1–3 (except Article 6(5)); verify regulated-product scope and conformity requirements |
| 2028+ | Audit cycles: assumed annual supervisory review of both regimes; AI Act Art 72/73 continuous |

## 3. CI trust backbone — current state and target architecture

### 3.1 Current state (sealed at dossier-337/338)

- Fail-closed promotion on main: 219/219 zero-trust posture checks green.
- Gate inputs today: commit SHA lineage, dossier Merkle root chain-linkage, three-signature PQC block (ML-DSA-87, Falcon-1024, SLH-DSA), OPA-Rego policy decisions, quorum transcript (zk voting N-series).
- Gap A: no obligation-completeness inputs (AI Act QMS object; DORA RoI entry).

### 3.2 Target architecture (end state 2028-Q1)

```text
PR opened
  └─ G1 INTEGRITY gates (current): lineage + PQC + Rego policy + quorum
  └─ G2 OBLIGATION gates (new): AI Act evidence object complete?
        Art 9 risk register entry   Art 10 data governance record
        Art 11/Annex IV tech doc    Art 12 logging design
        Art 13 instructions         Art 14 oversight design
        Art 15 accuracy/robustness  Art 17 QMS object
        Art 72 post-market plan     Art 73 incident pathway
      DORA evidence entry complete?
        Art 5-16 ICT RMF mapping    Art 17-23 incident procedure link
        Art 24-27 testing evidence  Art 28(3) RoI entry present
  └─ G3 HORIZON gates (shadow/readiness from 2027-Q2): Annex I conformity objects before 2028-08-02
  └─ G4 RUNTIME gates (new): promotion requires window alert state ≤ EL-1
        and T5 WORM Object Lock verification green (Edition 2 monitor)
  └─ MERGE → main → GitOps reconcile → attested deploy
```

All gates fail closed. Gate decisions are written to the WORM ledger (T3/T4 loop tasks) and become dossier Section 9/10 evidence.

### 3.3 Obligation-by-obligation gate mapping

| Gate | EU AI Act hook | DORA hook | Backbone artifact produced |
|---|---|---|---|
| G1 | Art 43 conformity evidence trail | Art 6(6)/Art 13 contractual assurance | Signed promotion record |
| G2-QMS | Art 17 quality management system | — | QMS evidence object (OSCAL component) |
| G2-LOG | Art 12 record-keeping/automatic logging | Art 17-23 incident log fields | Logging design record + log schema |
| G2-INC | Art 73 serious incident reporting | Art 19 reporting timelines | Incident pathway procedure (dual-regime) |
| G2-3P | — | Art 28(3) register of information | RoI entry per ICT dependency |
| G2-RISK | Art 9 risk management | Art 5-16 ICT RMF | Unified risk register entry |
| G3 | Art 6(1)/Annex I product obligations (application from 2028-08-02) | — | Conformity object for regulated products |
| G4 | Art 14/26 oversight & deployer duties | Art 10 detection/response | Runtime alert-state attestation |

## 4. Knowledge backbone — current state and target architecture

### 4.1 Current state

- Daily dossiers (337 sealed, 338 this window), chain-linked by Merkle roots; WORM ledger artifacts; OSCAL 1.1.2 crosswalk (17 regimes, rev 1166); TLA+ constitutional suite rev 1198; monitoring and alerting task register (WP-137).
- Gap B: corpus is integrity-indexed (roots) but not obligation-indexed (no Art-by-Art query surface).

### 4.2 Target architecture

1. **Obligation index layer:** each dossier section, monitoring task, gate record, and artifact gains an `obligations[]` field (regime + article + clause). The index is generated at seal time and verified by a Rego policy so an unindexed artifact fails G1.
2. **Supervisor query surface:** a read-only index over the corpus answering "which artifacts evidence Article X this quarter?" — rendered in the SPA's ComplianceMatrix and RegulatorExport pages (already implemented; the index feeds them).
3. **Dual-regime incident taxonomy:** one classification scheme serving AI Act Art 73 and DORA Art 17-23 fields, so a single runtime alert maps to both reporting regimes without re-classification.
4. **Retention policy:** 10-year WORM retention already simulated via Object Lock (COMPLIANCE mode) — aligned with the estate's SEC 17a-4-style evidence doctrine and sufficient for AI Act Art 12 "lifetime of the system" record-keeping and DORA supervisory review cycles (placeholder analysis; not legal advice).

## 5. Prioritized implementation roadmap (one lever per quarter)

| Quarter | Lever | Scope | Acceptance criteria |
|---|---|---|---|
| 2026-Q4 (this WP, WP-137/138) | L1 — Register & runtime gates | Monitoring register sealed (done); Edition 2 monitor with T5 + alert ladder (done); G4 runtime gate wired to promotion | G4 blocks a promotion when window alert ≥ ELEVATED (drill); T5 26/26 batches verified |
| 2027-Q1 | L2 — Obligation gate G2 (AI Act live regime) | QMS evidence object schema; Art 9-17, 72, 73 artifacts required for every AI-affecting PR; Rego verification | G2 fails closed on a PR missing the QMS object (drill); obligation index covers 100% of new artifacts |
| 2027-Q1 | L3 — Obligation gate G2 (DORA RoI) | Art 28(3) register entries for all simulated ICT dependencies; dual-regime incident taxonomy | RoI generator emits entries; incident drill maps one alert to both regimes |
| 2027-Q2 | L4 — G3 horizon gate (Annex I readiness) | Conformity object schema for product-embedded high-risk AI; dry-run on two simulated products | G3 active in shadow mode; gap report to quorum; application date 2028-08-02 |
| 2027-Q2/Q3 | L5 — TLPT cycle-2 readiness | Threat-led penetration testing program mapped to monitoring register tasks T1-T6/S1-S10; testing evidence artifacts | TLPT plan approved; testing evidence gates green |
| 2027-Q4 | L6 — Annex III application gate | Chapter III, Sections 1–3 evidence for applicable Article 6(2) / Annex III systems | Gate prepared for the 2 December 2027 application date; scope and transition conditions recorded |
| 2027-Q4 | L7 — Supervisor query surface | Obligation-indexed query surface live in SPA (ComplianceMatrix/RegulatorExport); quarterly obligation completeness report | A simulated supervisor query returns complete artifact lists for 12 sampled articles |
| 2028-Q1 | L8 — Steady-state audit mode | Annual evidence completeness cycle; post-market monitoring report automation (Art 72); incident reporting timeline drills (Art 73 + DORA Art 19) | Full-cycle drill passes; readiness CERTIFIED |

Each lever is scoped to one quarter and one decision, per estate doctrine. Dependencies run strictly L1→L2/L3→L4→L5/L6→L7→L8.

## 6. Risk register (top 5, placeholder likelihoods simulated)

| # | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| R1 | G2 gate schema drifts from actual article text | Medium | Gate invalid | EUR-Lex citation pinned in schema; quarterly re-verification step |
| R2 | Obligation index becomes stale on legacy artifacts | Medium | Gap B persists | Index backfill sprint in L2; fail-closed on unindexed promotion |
| R3 | Dual-regime incident taxonomy under-classifies | Low | Reporting delay | Taxonomy drill each quarter; supervisor review of mapping |
| R4 | TLPT findings collide with G2 rollout | Medium | Schedule slip | L5 scoped as readiness, remediation deferred to next lever |
| R5 | Annex I conformity evidence arrives late | Medium | 2028-08-02 miss | L4 shadow mode starts 2027-Q2, five quarters before the application date |

## 7. Verification and acceptance (this work package)

- AI Act dates in Section 2 are synchronized to the source-controlled EUR-Lex registry (`compliance/legal_milestones/eu_ai_act.json`): general application 2026-08-02; specified Article 5 amendments and the Article 50(2) transition 2026-12-02; Annex III Chapter III Sections 1–3 date 2027-12-02; Annex I date 2028-08-02; separate public-authority outer date 2030-08-02. DORA entered into force 2023-01-16 and has applied since 2025-01-17.
- L1 lever acceptance already executed: monitoring register sealed (16 tasks, T1-T6 + S1-S10); Edition 2 monitor live with alert ladder and T5 S3 Object Lock verification; unit and live-loop validation green (see the register's Section 7 validation record).
- The remaining levers (L2-L8) are plan items with acceptance criteria, not yet implemented; their artifacts are placeholders until their quarter arrives.

## 8. Limitations and placeholders

- This is a fictional governance simulation. GIEN, Omni-Sentinel, Sentinel v2.4, the dossier series, all telemetry values, counts (219 checks, 26 artifacts, 52 nodes, 1,510 replays), and risk likelihoods are simulated placeholders.
- The two regulations and their dates are real and cited to EUR-Lex; nothing in this plan constitutes legal advice, and article-to-backbone mappings are engineering interpretations, not counsel.
- Operational metrics (G-SRI, coherence, health percentages) are simulated; the CI gates described are target architecture for the simulation estate, not deployed financial-sector infrastructure.

</content>
