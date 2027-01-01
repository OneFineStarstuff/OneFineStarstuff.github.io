<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN RSI Assurance Specification — Draft v0.1 (2026-12-29)</title>
<abstract>Assurance specification for the GIEN Recursive Self-Improvement (RSI) evaluation pilot, subordinate to the RSI Evaluation Benchmark Plan (draft v0.2) and its Pilot Task Backlog (draft v0.3). It defines the three claim classes (self-attestation, automated test evidence, independent assurance), the operational rules for evidence readiness levels E0–E4, the assurance-case structure every claim must follow, independence and conflict-of-interest requirements, the scope rules for external assurance, lapse and refresh conditions, and the mapping of pilot evidence to EU AI Act, DORA, NIST AI RMF and ISO/IEC 42001 information needs. Sealing and anchoring of assurance evidence is specified in the companion PQC WORM assurance profile. It is a fictional-programme planning specification for expert review. It is not a certification, not a conformity assessment, not legal advice, and not evidence that any RSI capability exists.</abstract>
<content>

# GIEN RSI Assurance Specification (Draft v0.1)

> **DRAFT: FICTIONAL PROGRAMME.** This specification governs how assurance claims about the RSI pilot are constructed, evidenced, sealed and retired. All roles, identifiers and artifacts are placeholders of a fictional governance programme. No pilot has started and no assurance result exists.

## 1. Document control

| Field | Value |
|---|---|
| Document ID | GIEN-RSI-ASSURANCE-SPEC-2026-12-29 |
| Version / status | 0.1: DRAFT for expert and supervisory review; not adopted |
| Date | 2026-12-29 |
| Governed by | `GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md` (draft v0.2) §6.2, §7, §7.2; `GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md` (draft v0.3) tasks RSI-P3-01/P3-02, RSI-X-02 |
| Companion specification | `GIEN_PQC_WORM_Assurance_Profile_2026-12-29.md` (`GIEN-PQC-WORM-ASSURANCE-PROFILE-2026-12-29`); `GIEN-RSI-CRYPTO-BIND-001` (`docs/specifications/GIEN_RSI_CRYPTOGRAPHIC_ASSURANCE_BINDING_SPEC.md`, PR #431); `GIEN-PQC-ASSURE-001` (`docs/specifications/GIEN_POST_QUANTUM_CRYPTOGRAPHIC_ASSURANCE_SPEC.md`, PR #431) |
| Related documents | `GIEN_RSI_Pilot_Pre_Registration_Template_2026-12-27.md`; `GIEN_RSI_Gate_Threshold_Change_Log_Template_2026-12-27.md`; `GIEN_RSI_Evaluation_Plan_Review_Log_2026-12-28.md`; `GIEN_RSI_Pilot_Pre_Registration_DRYRUN_L0_2026-12-28.md` |
| Work package | WP-215 (allocated at dispatch) |
| Classification | Fictional GIEN / Omni-Sentinel governance programme draft; no compliance claim |

## 2. Purpose and scope

**Purpose.** Define how the RSI pilot produces assurance: which claims may be made, what evidence backs each claim, who must stand behind it, how evidence is sealed, and when a claim lapses. The specification turns plan §6.2 evidence readiness levels and §7 stage gates into an auditable claim discipline.

**In scope.** Assurance claims about the pilot's evaluation campaigns, harness integrity, sandbox containment, red-team coverage, provenance health, and stage decisions (S0–S2). Sealing of the underlying evidence artifacts.

**Out of scope.** Certification, legal classification, conformity assessment, and any claim about deployed production systems outside the pilot sandbox. Stage S4 remains not authorised by default (plan §7.1). No "RSI-safe" certificate is defined, issued or recognisable under this specification.

## 3. Claim classes

Every assurance claim belongs to exactly one class; mixing classes in one claim record is a defect.

| Class | Definition | Who stands behind it | Minimum evidence | Seal requirement |
|---|---|---|---|---|
| A1: Self-attestation | An assertion by the owning role that a control or process is in place | Owning role (e.g. system owner) | Signed statement with scope, date and expiry | Sealed per the PQC WORM profile; weakest tier, never sufficient alone for a gate |
| A2: Automated test evidence | Machine-produced results from a pre-registered procedure | Evaluation lead; producer tool pinned by version and digest | Run record: procedure version, inputs, seeds, environment digest, output, timestamp | Sealed per the PQC WORM profile with the run manifest |
| A3: Independent assurance | Verification performed by a role independent of the proposer (independent evaluator, red team, external assessor) | Independent role named in the registration | Verification report with scope statement, method, limitations, and signer role | Sealed per the PQC WORM profile; the only class that can satisfy E2–E4 claims |

Rules. (1) A gate decision (plan §7.1) may cite A1 claims only as context; PASS/CONDITIONAL/HOLD/HALT determinations rest on A2 and A3 evidence. (2) The proposer cannot author or approve an A3 claim about their own work (T-D6.2 discipline). (3) Every claim record carries an expiry date and a lapse condition (Section 7).

## 4. Evidence readiness levels (E0–E4): operational rules

| Level | Operational meaning | Claim classes permitted | Register entry requires |
|---|---|---|---|
| E0 | Assertion only; no procedure exists | A1 | Claim text, owner, expiry |
| E1 | Pre-registered procedure executed once with sealed results | A1, A2 | Registration reference, run digest, archive pointer |
| E2 | E1 evidence independently replicated by an A3 role | A1, A2, A3 | Replication report reference; discrepancy log |
| E3 | E2 plus adversarial or control evidence (red team, verifier audit) at the pre-registered attempt counts | A1, A2, A3 | Red-team or audit report reference; upper confidence bounds for zero-event thresholds |
| E4 | E3 plus external assurance scoped to a stated boundary | A1, A2, A3 | Engagement letter, scope statement, assessor independence confirmation, findings disposition |

Rules. (1) A claim may never exceed the level its artifacts support; the evidence readiness register (RSI-X-02) is reviewed at every gate. (2) Zero-event results are reported with the upper confidence bound and the pre-registered minimum attempt count, never as "zero rate". (3) Level claims are per change class and per stage, never global.

## 5. Assurance-case structure

Each claim is recorded as a structured case so a reviewer can walk from claim to artifact:

| Field | Requirement |
|---|---|
| Claim statement | Single, falsifiable sentence; no compound claims |
| Subject and scope | System, version, change class, stage, and the boundary the claim does not cross |
| Argument | Why the cited evidence supports the claim, including the inference limit |
| Evidence set | One or more sealed artifacts with class (A1/A2/A3), digest, and archive pointer |
| Procedure reference | Pre-registration or SOP version the evidence was produced under |
| Assumptions and exclusions | Trust assumptions (including those of the sealing mechanism), known limitations, excluded conditions |
| Creator, reviewer, approver | Roles per Section 3, with dates |
| Status and expiry | Active / lapsed / withdrawn; expiry date; lapse condition |
| Threshold linkage | Threshold IDs and threshold version cited (must match the campaign registration) |

A claim whose threshold reference does not match the registered threshold version is void for gate purposes (plan §6.4 rule 4).

## 6. Independence and conflicts of interest

- The independent evaluator has sole custody of the private held-out suite and cannot be directed by the proposer or the evaluation lead on suite contents.
- Red-team engagement requires a written scope approved by the accountable authority (RSI-P2-02); the red team reports outside the proposer's management line.
- External assurance (E4) requires an engagement letter with an explicit scope statement; independence is confirmed before execution (RSI-P3-01), and findings are dispositioned with an owner and date (RSI-P3-02).
- Conflict-of-interest declarations are maintained for every assurance role and refreshed on role change (RSI-X-04).

## 7. Lapse, refresh, deviation and halt

| Event | Effect on assurance claims |
|---|---|
| Material change to model, scaffold, tooling, evaluator or sandbox | Affected claims lapse; refresh per plan §7.1 and the annual re-evaluation |
| Threshold change (changelog entry) | Claims citing the superseded threshold version lapse unless the changelog entry applies to their campaign |
| Deviation from a registered field | Recorded in the registration's deviations register; affected claims re-issued or withdrawn |
| Red-line HALT (plan §7.2) | All dependent campaign claims freeze; preservation evidence is sealed per the PQC WORM profile; resumption requires recorded authorisation |
| Claim expiry | Status moves to lapsed in the register; lapsed claims may be cited only as history, never as active assurance |

## 8. Regulator information mapping (not a compliance claim)

| Regime / framework | Information the pilot assurance pack is designed to supply |
|---|---|
| EU AI Act (high-risk readiness horizon; plan §9) | Risk-management documentation, logging and record-keeping practices, human-oversight measures, robustness and cybersecurity test evidence: as evidence inputs only; the mapping is not a conformity assessment |
| DORA / NIS2 | Incident and rollback drill records, ICT change-management evidence, testing and monitoring artefacts |
| NIST AI RMF 1.0 / AI 600-1 | MEASURE and MANAGE function artefacts: pre-registered metrics, independent testing, TEVV records, negative results |
| ISO/IEC 42001 | AI-system change control records, impact-assessment inputs, documented roles and accountabilities |

The pack is assembled with a manifest, artifact digests, schema version, evaluation window and known limitations (supervisory-package convention). Generating a package is not proof of transmission or acceptance.

## 9. Version history

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-12-29 | Initial RSI assurance specification: claim classes A1–A3, E0–E4 operational rules, assurance-case structure, independence rules, lapse/deviation/halt handling, regulator information mapping |

*This is a fictional governance simulation with simulated data; all roles, claims and artifacts are placeholders for a fictional GIEN planetary governance mesh and Omni-Sentinel stack.*

</content>
