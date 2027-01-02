# GIEN/Sentinel CI Trust Backbone and Knowledge Backbone — Deep Research, Prioritized Implementation, and Compliance Plan (EU AI Act (EU) 2024/1689 and DORA (EU) 2022/2554 Mapped)

<title>
GIEN/Sentinel CI Trust Backbone and Knowledge Backbone — Implementation and Compliance Plan Mapped to EU AI Act (Regulation (EU) 2024/1689) and DORA (Regulation (EU) 2022/2554) Timelines (WP-137, 2026-12-03)
</title>

<abstract>
Deep research and prioritized implementation and compliance plan for the two structural backbones of the GIEN/Sentinel governance estate: the CI trust backbone (the fail-closed promotion pipeline from branch to production) and the knowledge backbone (the regulator-navigable corpus of dossiers, registries, policies, and evidence). The regulatory timeline reflects Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744 and the EUR-Lex consolidated text dated 27 July 2026: the Act entered into force on 1 August 2024; Chapters I and II apply from 2 February 2025, with specified additional Article 5 provisions from 2 December 2026; specified additional chapters and provisions apply from 2 August 2025; and the general application date is 2 August 2026. The general date does not make the deferred high-risk regime live: Chapter III Sections 1–3 apply to Article 6(2)/Annex III systems from 2 December 2027 and Article 6(1)/Annex I systems from 2 August 2028, subject to the Article 6(5) exception. Article 111 also sets a 2 December 2026 transition for qualifying pre-existing synthetic-content systems under Article 50(2), a 2 August 2030 date for high-risk systems intended for public authorities, and a 31 December 2030 compliance date for qualifying Annex X large-scale IT system components. DORA entered into force on 16 January 2023 and its substantive obligations have applied since 17 January 2025. This plan prioritizes currently applicable duties and evidence preparation ahead of the staged 2027–2028 high-risk dates. Applicability must be assessed for each system and operator; dates alone establish neither scope nor compliance. All GIEN/Sentinel operational metrics referenced are simulated placeholders for a fictional governance simulation; the regulations and dates are real and cited to EUR-Lex.
</abstract>

<content>

## 1. Executive summary

The GIEN/Sentinel estate runs two structural backbones. The **CI trust backbone** is the promotion pipeline that moves governance artifacts, code, and models from branch to main to production, gated by dossier lineage, PQC signatures, quorum decisions, and compliance-as-code checks. The **knowledge backbone** is the corpus that makes the estate legible to supervisors: daily dossiers, the monitoring and alerting task register, control catalogs, treaty filings, and machine-readable evidence registries.

As of the plan date (2026-12-03), both backbones operate at GREEN EL-1 in the fictional simulation (dossier series 2026-337/338), but four structural gaps were identified by the WP-137 deep research review:

- **Gap A (trust):** CI gates verify integrity (signatures, roots, lineage) but not yet obligation completeness — an EU AI Act Article 17-style quality-management evidence object and a DORA Article 28(3)-style register-of-information entry are not yet mandatory gate inputs.
- **Gap B (knowledge):** The corpus is sealed and chain-linked (Merkle roots, WORM ledger) but not yet obligation-indexed — a supervisor cannot query "show me every artifact that evidences AI Act Article 12 record-keeping."
- **Gap C (cadence):** Monitoring loops run continuously, but the linkage from a runtime alert to the incident-classification fields DORA expects for ICT-related incidents is manual.
- **Gap D (horizon):** The amended high-risk timetable requires separate readiness gates for Article 6(2)/Annex III systems by 2 December 2027 and Article 6(1)/Annex I systems by 2 August 2028.

This plan closes all four gaps in priority order over five quarters (2026-Q4 through 2028-Q1), with acceptance criteria per lever, honoring the estate's operating doctrine: one decision, one quarter, one lever.

## 2. Regulatory timeline mapping (EUR-Lex verified)

### 2.1 EU AI Act — Regulation (EU) 2024/1689

| Date | Milestone | Status at plan date (2026-12-03) |
|---|---|---|
| 2024-08-01 | Regulation entered into force (20 days after Official Journal publication) | Passed |
| 2025-02-02 | Chapters I and II apply; Article 5 prohibitions and Article 4 AI literacy duties, subject to the specifically deferred Article 5 provisions below | Passed |
| 2025-08-02 | Chapter III Section 4, Chapters V, VII and XII, and Article 78 apply, subject to the Article 101 exception | Passed |
| 2026-07-27 | Articles 102–110 apply under the amending Regulation (EU) 2026/1744 | Passed |
| 2026-08-02 | General date of application; Article 50 transparency duties apply according to scope. This is not the Annex III or Annex I high-risk application date. | LIVE — 4 months in force |
| 2026-12-02 | Specified additional Article 5 provisions apply; Article 111(4) steps for qualifying pre-existing synthetic-content systems under Article 50(2) are due | Effective — 1 day before plan date |
| 2027-08-02 | Article 111(3) transition for qualifying pre-existing GPAI models placed on the market before 2 August 2025 | Forward — limited to the stated GPAI transition |
| 2027-12-02 | Chapter III Sections 1–3 apply to Article 6(2)/Annex III high-risk systems, except Article 6(5) | Forward |
| 2028-08-02 | Chapter III Sections 1–3 apply to Article 6(1)/Annex I high-risk systems, except Article 6(5) | Forward |
| 2030-08-02 | Article 111(2) transition for providers and deployers of high-risk AI systems intended for public authorities | Long-horizon |
| 2030-12-31 | Article 111(1) compliance date for qualifying Annex X large-scale IT system components placed on the market or put into service before 2 August 2027 | Long-horizon — Annex X only |

The 2 August 2026 general application date must not be read as activating the deferred Chapter III Sections 1–3 high-risk requirements for Annex III or Annex I systems. The dates above do not establish that any individual system or operator is in scope. Use the system- and operator-specific applicability assessment and the shared machine-readable register at `compliance/eu_ai_act_milestones.json`.

**Duties already applicable at the plan date:** Chapters I and II (with the additional Article 5 provisions from 2 December 2026); the provisions listed in Article 113(3)(b); the general application provisions from 2 August 2026, including Article 50 transparency obligations, subject to the Act's scope and transitional rules.

**High-risk evidence preparation:** For systems classified under Article 6(2)/Annex III, prepare for Chapter III Sections 1–3 from 2 December 2027. For systems classified under Article 6(1)/Annex I, prepare for those Sections from 2 August 2028. Article 6(5) remains an express exception in Article 113(3)(c). Article 111 transitional rules and the relevant provider/deployer role must be assessed separately. The Article 111(1) date of 31 December 2030 applies only to qualifying components of the large-scale IT systems listed in Annex X that were placed on the market or put into service before 2 August 2027.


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
| Current–2027-12-01 | General AI Act application and Article 50 transparency duties are active; prepare and scope high-risk evidence ahead of the Annex III date. DORA steady-state incident classification and RoI remain current. |
| 2027-02 | DORA TLPT cycle-2 window for the estate (3-year cadence from 2024-cycle) |
| 2027-12-02 | Annex III / Article 6(2) high-risk provisions in Chapter III Sections 1–3 begin to apply, except Article 6(5). |
| 2028-08-02 | Annex I / Article 6(1) high-risk provisions in Chapter III Sections 1–3 begin to apply, except Article 6(5). |
| 2030-08-02 | Article 111(2) public-authority high-risk transition date. |
| 2030-12-31 | Article 111(1) compliance date for qualifying Annex X large-scale IT system components only. |
| 2028+ | Audit cycles: assumed annual supervisory review of both regimes; continuous duties remain subject to their own scope and dates. |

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
  └─ G3 HORIZON gates (new from 2027-Q2): Annex I conformity objects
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
| G3 | Art 6(1)/Annex I product obligations | — | Conformity object for regulated products |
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
| 2027-Q1 | L2 — Obligation gate G2 (current duties + high-risk readiness) | QMS evidence-object schema; stage Articles 9–17, 72 and 73 evidence by system class and the applicable Annex III / Annex I date; Rego verification | G2 fails closed on missing evidence inputs; the obligation index is ready before each applicable high-risk date |
| 2027-Q1 | L3 — Obligation gate G2 (DORA RoI) | Art 28(3) register entries for all simulated ICT dependencies; dual-regime incident taxonomy | RoI generator emits entries; incident drill maps one alert to both regimes |
| 2027-Q2 | L4 — G3 horizon gate (Annex I) | Conformity object schema for product-embedded high-risk AI; dry-run on two simulated products | G3 active in shadow mode; gap report to quorum |
| 2027-Q2/Q3 | L5 — TLPT cycle-2 readiness | Threat-led penetration testing program mapped to monitoring register tasks T1-T6/S1-S10; testing evidence artifacts | TLPT plan approved; testing evidence gates green |
| 2028-Q2 | L6 — Annex I enforcement readiness | G3 promoted to enforcing before the statutory date; technical documentation templates for regulated products | Controls and evidence are ready before 2 August 2028; system scope is assessed per operator |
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
| R5 | Annex I conformity evidence arrives late | Medium | 2028-08-02 miss | L4 shadow mode starts 2027-Q2, providing more than one year of runway |

## 7. Verification and acceptance (this work package)

- Key AI Act dates were re-verified against the EUR-Lex consolidated text dated 2026-07-27, as amended by Regulation (EU) 2026/1744: entry into force 2024-08-01; general application 2026-08-02; specified Article 5 and Article 111(4) transitions 2026-12-02; Annex III 2027-12-02; Annex I 2028-08-02; the Article 111(2) public-authority transition 2030-08-02, and the narrowly scoped Article 111(1) Annex X transition 2030-12-31. DORA entered into force 2023-01-16 and has applied since 2025-01-17. The shared date register is `compliance/eu_ai_act_milestones.json`.
- L1 lever acceptance already executed: monitoring register sealed (16 tasks, T1-T6 + S1-S10); Edition 2 monitor live with alert ladder and T5 S3 Object Lock verification; unit and live-loop validation green (see the register's Section 7 validation record).
- The remaining levers (L2-L8) are plan items with acceptance criteria, not yet implemented; their artifacts are placeholders until their quarter arrives.

## 8. Limitations and placeholders

- This is a fictional governance simulation. GIEN, Omni-Sentinel, Sentinel v2.4, the dossier series, all telemetry values, counts (219 checks, 26 artifacts, 52 nodes, 1,510 replays), and risk likelihoods are simulated placeholders.
- The two regulations and their dates are real and cited to EUR-Lex; system- and operator-specific applicability must be assessed independently. Nothing in this plan constitutes legal advice, and article-to-backbone mappings are engineering interpretations, not counsel.
- Operational metrics (G-SRI, coherence, health percentages) are simulated; the CI gates described are target architecture for the simulation estate, not deployed financial-sector infrastructure.

</content>
