# GIEN EU Regulatory Compliance and Systemic Risk Daily Dossier — 2026-12-31 (EU companion to GIEN-DOSSIER-2026-365)

**Header block.** Dossier GIEN-EU-RC-2026-365-COMPANION | Thursday 2026-12-31, EU companion edition | Evaluation window: trailing 24 hours, 2026-12-29 22:00 UTC → 2026-12-30 22:00 UTC (preparation cutoff); the canonical fixed-cutoff window for GIEN-DOSSIER-2026-365 closes 2026-12-31 09:00 UTC and was still open at preparation | Work package WP-221 | Baseline: sealed dossier-364. Repository facts, work-package states and EU legal citations are REAL; every governance indicator, index, digest and signature is a FICTIONAL SIMULATED placeholder.

## Companion checklist

- [x] Step 1 — authoritative EU legal baseline re-verified (AI Act, CRA, NIS2, DORA, EU PQC Recommendation)
- [x] Step 2 — trailing-24h repository and deployment aggregation (5 merges; 96 open pull requests; account-level 35-repository scan)
- [x] Step 3 — simulated systemic-risk indices continued from the sealed dossier-364 baseline; OSCAL rev 1165, delta 0
- [x] Step 4 — governance, DevSecOps and cryptographic controls assessed against the mapped EU instruments
- [x] Step 5 — regulator-ready dossier: PQC/RSI assurance specifications, main-branch fixes, recommendations, rollout plan, template, probing questions

## 1. Executive summary

Five work packages merged to main between 09:34 UTC and 12:49 UTC on 2026-12-30: WP-217 (sealed dossier GIEN-DOSSIER-2026-364), WP-215 (RSI assurance specification and PQC WORM assurance profile), WP-204 (GIEN-RSI-01 evidence-first specification), WP-218 (terminology fix) and WP-220 (webapp fixture upgrade to the sealed dossier-364 series). Ninety-six pull requests stood open at the preparation cutoff, led by PR #438 (the pending dossier-365 vehicle) and PR #435 (the PQC signed evidence envelope contract). Across the 35-repository OneFineStarstuff account, no repository other than OneFineStarstuff.github.io recorded activity in the window.

The EU baseline has hardened: the AI Act is generally applicable since 2 August 2026 and the Cyber Resilience Act has imposed its Article 14 reporting cascade since 11 September 2026. Control posture: the A1/A2/A3 claim classes and E0-E4 ladder of the RSI Assurance Specification align well with AI Act Articles 9, 12, 14 and 15, but every assurance claim today sits at E0 and no A3 engagement exists. Simulated indices continue the dossier-364 trend: G-SRI 21.6 (-0.1), alert GREEN, EL-1, OSCAL delta 0 at revision 1165 (the revision-1166 advance remains a proposed diff).

## 2. Provenance boundary

| Category | Status | Coverage |
|---|---|---|
| Repository facts | REAL | PR numbers, commits, merge/update timestamps, branches, file paths, CI observations from the public GitHub record |
| EU legal texts | REAL | Instrument numbers, article references, application dates, cited to EUR-Lex / Commission portals |
| Programme documents | REAL | Quotations from the RSI Assurance Specification and PQC WORM Assurance Profile as committed |
| Systemic-risk indices | SIMULATED | S_sys, G-SRI, C-SRI, G-SRI-VII, A-SRI, P-SRI, CGR-I, CCR-I, p(doom), drift, deltas — placeholders continued from dossier-364 |
| Sealing values | SIMULATED | Window Merkle root and three post-quantum signature placeholders, deterministically derived |
| Compliance claims | NONE | Not a legal-compliance determination, conformity assessment, independent assurance or regulator approval |

## 3. Authoritative EU legal baseline (Step 1)

**AI Act (Regulation (EU) 2024/1689).** In force 2024-08-01; generally applicable 2026-08-02; GPAI systemic-risk duties (Article 55) since 2025-08-02; Annex I high-risk regime phases in 2028-08-02. Operative articles for the GIEN evidence chain: Art. 9 risk management ↔ RSI stage gates S0-S2 with default-not-authorised S4; Art. 11-12 documentation and logging ↔ hash-chained evidence registry; Art. 14 human oversight ↔ the A3 independence rule; Art. 15 accuracy/robustness/cybersecurity ↔ E3 adversarial evidence; Art. 55 GPAI systemic-risk evaluation ↔ the telemetry design; Art. 72 post-market monitoring ↔ lapse and refresh rules.

**Cyber Resilience Act (Regulation (EU) 2024/2847).** In force 2024-12-10; Article 14 reporting cascade in application since 2026-09-11 (24-hour early warning, 72-hour main notification, 14-day/one-month final reports to the CSIRT and ENISA); full essential requirements with CE marking from 2027-12-11. No ENISA-platform connector exists yet — a design-stage gap (G-06), not a violation: the programme places no product on the EU market.

**NIS2 (Directive (EU) 2022/2555).** Articles 20-23: management-body approval, proportionate risk-management measures, 24h/72h/one-month incident sequence; transposition under way since 2024-10-17. The RSI specification already maps incident and rollback drill records to the DORA/NIS2 information needs.

**EU PQC Recommendation (Commission Recommendation (EU) 2024/1101, 2024-04-11).** Coordinated implementation roadmap for the transition to post-quantum cryptography: Member States should begin transitioning by end-2026, high-risk use cases prioritised — the policy anchor for the PQC WORM algorithm trio and migration plan.

| Instrument | Reference | Key dates | Status for the programme |
|---|---|---|---|
| EU AI Act | Regulation (EU) 2024/1689 | In force 2024-08-01; generally applicable 2026-08-02; Annex I from 2028-08-02 | Design baseline for assurance-evidence structure |
| Cyber Resilience Act | Regulation (EU) 2024/2847 | In force 2024-12-10; Art. 14 since 2026-09-11; full application 2027-12-11 | Incident-cascade design target; no product placed on market |
| NIS2 Directive | Directive (EU) 2022/2555 | Transposition from 2024-10-17 | Management-body and supply-chain evidence mapping |
| EU PQC Recommendation | Commission Recommendation (EU) 2024/1101 | Adopted 2024-04-11; transition to begin by end-2026 | Policy anchor for the PQC WORM algorithm trio |
| ISO/IEC 42001 | ISO/IEC 42001:2023 | Published 2023 | AI management-system control set for the crosswalk |
| NIST AI RMF | AI RMF 1.0 / AI 600-1 | Published 2023-2024 | MEASURE/MANAGE artefact structure for E-levels |
| OSCAL | OSCAL 1.1.2 | Current tooling release | Crosswalk format; rev 1165 at cutoff, rev 1166 proposed |

## 4. Trailing 24-hour aggregation (Step 2)

Window 2026-12-29 22:00 UTC → 2026-12-30 22:00 UTC (preparation cutoff). Repository: OneFineStarstuff/OneFineStarstuff.github.io, branch main. Account-level scan: 35 repositories; no repository other than OneFineStarstuff.github.io recorded activity in the window (latest elsewhere: AI-Safety-Report-Generator and Enterprise-AI-Governance-Hub updated 2026-12-22; Gien.mesh, Omni-Sentinel-App and Prompt-Architect created 2026-12-16, 10 open issues between them).

### 4.1 Merges to main in the window

| Commit | PR / WP | Merged (UTC) | Substance |
|---|---|---|---|
| 0b9849b | #436 / WP-217 | 2026-12-30 09:34 | Sealed dossier-2026-364; Merkle root 0x7c0d4dac...c248 |
| 737a7e1 | #437 / WP-218 | 2026-12-30 12:44 | Textlint terminology fix in the dossier-364 transmission manifest |
| b1e4553 | #433 / WP-215 | 2026-12-30 12:44 | RSI assurance specification + PQC WORM assurance profile (design documents) |
| fa3bcac | #422 / WP-204 | 2026-12-30 12:44 | GIEN-RSI-01 evidence-first specification (taxonomy, threat model, registry, validator) |
| 20a16f8 | #439 / WP-220 | 2026-12-30 12:49 | Webapp fixtures pointed at sealed dossier-2026-364 |

### 4.2 Open work-package inventory (most decision-relevant of 96)

| PR | Work package | State and last signal | Assessment |
|---|---|---|---|
| #438 | WP-219 dossier 2026-12-31 | Open; created 2026-12-30 12:26 UTC | Dossier-365 vehicle; complete and merge after the canonical window closes |
| #435 | WP-214 PQC evidence envelope | Open; updated 2026-12-30 21:20 UTC | PQC signed evidence envelope contract; core input to the crypto assessment |
| #431 | PQC and RSI specifications | Open; created 2026-12-29 13:49 UTC | Content landed via #433; candidate for closure with cross-reference |
| #427 | WP-211 RSI Phase 0 pack | Open; updated 2026-12-27 13:48 UTC | RSI Phase 0 readiness (review log, dry-run L0 pre-registration) |
| #425 | Supervisory evidence companion | Open; vercel activity 2026-12-30 21:25 UTC | 2026-12-27 companion, regulator briefing summary, draft RSI benchmark plan |
| #421 | WP-207 governance supplement | Open; updated 2026-12-26 14:25 UTC | Enterprise AI governance architecture and dashboard supplement |
| #419 | WP-205 UX and accessibility | Open; updated 2026-12-25 12:10 UTC | Toast rendering, theme persistence, deterministic IDs, dialog focus trap, aria-pressed filters |
| #415 | WP-206 dependency advisories | Open; updated 2026-12-29 03:42 UTC | Dependency remediation; security-relevant |
| #414 | WP-205 Netlify migration | Open; updated 2026-12-26 03:28 UTC | Migrate the Netlify build target to the canonical gien-platform |
| #434 | WP-216 dossier-364 | Open; superseded by #436 | Close with cross-reference |
| #430 | WP-213 dossier-363 | Open; superseded by #432 | Close with cross-reference |
| #426 | WP-210 dossier-362 | Open; superseded by #428 | Close with cross-reference |

### 4.3 CI and deployment posture

Strongest control: branch-level platform CI (npm ci, high-severity npm audit, Node provenance and dependency test suite 83/83 passing at the last recorded head, TypeScript/Vite production build, dev-server smoke test; zero audit vulnerabilities). Netlify is degraded by account capacity (previews skipped: build usage exceeded) and the root netlify.toml still targets next-app rather than the canonical gien-platform (PR #414 open). Quality-gate debt: Codacy reported 770 new issues against a zero-new-issues threshold; the vulnerability-analysis integration needs reinstallation (integration blocker, not a code finding). Vercel preview checks remained active.

## 5. Simulated systemic-risk indices and OSCAL delta (Step 3)

All values are fictional simulated placeholders continued from the sealed dossier-364 baseline under the series trend model. No live telemetry is connected.

| Index | Dossier-364 (sealed) | 365 companion (simulated) | Delta |
|---|---|---|---|
| S_sys | 0.134 | 0.133 | -0.001 |
| G-SRI | 21.7 | 21.6 | -0.1 |
| C-SRI | 12.1 | 12.0 | -0.1 |
| G-SRI-VII | 24.3 | 24.2 | -0.1 |
| A-SRI | 15.3 | 15.2 | -0.1 |
| P-SRI | 10.6 | 10.5 | -0.1 |
| CGR-I | 15.1 | 15.0 | -0.1 |
| CCR-I | 13.7 | 13.6 | -0.1 |
| p(doom) | 0.05% | 0.05% | held at kernel floor |
| Drift (sigma) | 0.0 | 0.0 | centered |
| OSCAL delta | 0 at rev 1165 | 0 at rev 1165 | no crosswalk drift; rev 1166 proposed |
| Evidence quote age | 12 h | 10 h | at seal, simulated |

The crosswalk on main stands at catalog revision 1165 with a delta of zero: the 18 mapped regimes (15 real instruments and 3 fictional treaty constructs) are stable. The revision-1166 advance (eu-pqc-transition and rsi-assurance regimes) exists only as a proposed diff pending expert review; its merge will be the next non-zero delta. Alert level GREEN at EL-1.

## 6. Control assessment against EU standards (Step 4)

**6.1 Governance.** The RSI Assurance Specification's three claim classes are well-formed for EU evidentiary purposes; the E0-E4 ladder operationalises how much trust each claim can carry, and its rules (zero-event results reported with upper confidence bounds at pre-registered attempt counts; level claims per change class and per stage) anticipate exactly the objections a notified body would raise under an AI Act conformity assessment. All claims today sit at E0; no A3 engagement exists (gap G-02).

**6.2 DevSecOps.** Genuinely fail-closed where it counts: the provenance model landed via WP-205 makes simulated data impossible to mistake for verified evidence; the verification-service contract specifies JWS receipts over RFC 8785 canonical claims with server-managed trust stores and nonce replay detection; the dependency policy is enforced in CI (pinned ranges, lockfile-manifest match, high-severity audit gate). Gaps: no ENISA Single Reporting Platform connector for the CRA Article 14 duty and no management-body approval record for NIS2 Article 20 (G-06, G-07).

**6.3 Cryptography (PQC and WORM).** The algorithm trio is well chosen and correctly cited; the implementation boundary between the local simulation logger and the production column (Object Lock compliance mode, HSM custody, FIPS-validated modules, true Merkle-DAG) is explicit; re-labelling simulation output as production-sealed is a red-line violation.

**6.4 Gap register.**

| ID | Area | Gap | Priority | Target |
|---|---|---|---|---|
| G-01 | Dossier integrity | dossier-365 not sealed; PR #438 open, canonical window still open at preparation | P1 | 24 hours |
| G-02 | Assurance evidence | All RSI claims at E0; no A2 pre-registered run, no A3 engagement | P1 | 30 days |
| G-03 | PQC production column | HSM custody, Object Lock compliance mode, FIPS-validated modules, true Merkle-DAG unimplemented | P1 | 60 days |
| G-04 | Security | Dependency advisory remediation (#415) unmerged; vulnerability-analysis app needs reinstall | P1 | 30 days |
| G-05 | Deployment | Netlify target split; preview capacity exhausted | P2 | 30 days |
| G-06 | CRA readiness | No ENISA-platform connector or cascade procedure | P2 | 90 days |
| G-07 | NIS2 readiness | No management-body approval record | P2 | 90 days |
| G-08 | Accessibility | Console UX/a11y fixes (#419) open | P2 | 60 days |
| G-09 | Quality gate | Codacy 770-issue backlog | P3 | 90 days |
| G-10 | Housekeeping | Superseded dossier PRs and specification PR awaiting closure (of 96 open) | P3 | 24 hours |

## 7. PQC and RSI assurance specifications (Step 5 focus)

Both landed on main via WP-215 (PR #433, merged 2026-12-30 12:44 UTC), dated 2026-12-29, draft v0.1 for expert review — planning specifications of a fictional programme, not certifications and not evidence that any RSI capability or production seal exists.

### 7.1 RSI Assurance Specification — claim classes and evidence readiness

| Class | Definition | Backed by | Gate standing |
|---|---|---|---|
| A1 — Self-attestation | Assertion by the owning role | Signed statement with scope, date, expiry | Weakest tier; never sufficient alone for a gate |
| A2 — Automated test evidence | Machine-produced results from a pre-registered procedure | Run record: procedure version, inputs, seeds, environment digest, output, timestamp | Supports gate determinations together with A3 |
| A3 — Independent assurance | Verification by a role that cannot be directed by the proposer | Verification report with scope, method, limitations, signer role | Only class that can satisfy E2-E4 claims |

| Level | Operational meaning | Register entry requires |
|---|---|---|
| E0 | Assertion only; no procedure exists | Claim text, owner, expiry |
| E1 | Pre-registered procedure executed once with sealed results | Registration reference, run digest, archive pointer |
| E2 | E1 independently replicated by an A3 role | Replication report; discrepancy log |
| E3 | E2 plus adversarial/control evidence at pre-registered attempt counts | Red-team or audit report; upper confidence bounds for zero-event thresholds |
| E4 | E3 plus external assurance scoped to a stated boundary | Engagement letter, scope statement, independence confirmation, findings disposition |

Rules: a claim may never exceed the level its artifacts support; zero-event results carry the upper confidence bound and the pre-registered minimum attempt count, never a zero rate; level claims are per change class and per stage. Claims lapse on material change, threshold supersession, deviation and expiry; a red-line HALT freezes dependent claims.

### 7.2 PQC WORM Assurance Profile — algorithms and implementation boundary

| Role | Algorithm / parameter set | Standardisation status | Applied to |
|---|---|---|---|
| Primary signature | ML-DSA-87 | FIPS 204 (published) | Highest-margin lattice signature (2,592 B key, 4,627 B signature) |
| High-throughput signature | Falcon-1024 | NIST-selected; standardisation in progress | Compact high-volume sealing; gated on final standard publication |
| Backstop signature | SLH-DSA-SHA2-256s | FIPS 205 (published) | Hash-based backstop on roots and Falcon-anchored batches |
| Record digest | SHA-384 | FIPS 180-4 | Digest of the canonicalised record |
| Window root | SHA-384 Merkle-DAG root (0x + 64 hex) | Dossier-chain convention | One frozen root per window, chain-linked |

| Aspect | Current repository state | Production requirement |
|---|---|---|
| Storage | Local JSON batches, simulated lock metadata | Object Lock compliance mode, versioning, second-jurisdiction replication |
| Integrity tag | Demo HMAC-SHA512, demo-only key | Real PQC signatures from FIPS-validated modules; HSM dual-control custody |
| Digest semantics | Flat batch digest, explicitly not a Merkle tree | True Merkle-DAG with per-window frozen roots |
| Signature scheme | Placeholder labels only | ML-DSA-87 + Falcon-1024 + SLH-DSA backstop |
| Trust label | simulation on every artifact | production-sealed only after verification on the production stack |

Verification is fail-closed at five points (record, signature, chain, lock, freshness); any failure makes the evidence unusable for gate decisions until re-sealed. No production signing key may ever exist in a repository, image or environment variable.

### 7.3 Acceptance criteria for a regulator

| Check | What to verify | Where |
|---|---|---|
| Claim discipline | Gate determinations cite A2/A3; claims carry class, digest, expiry, threshold linkage | Evidence readiness register (planned, RSI-X-02) |
| Ladder honesty | No claim above its evidence level; upper bounds on zero events | Claim records |
| Sealing chain | Window roots chain-linked; trio signatures and SLH-DSA countersignature present | Dossier sealing blocks |
| Boundary honesty | trust_label = simulation everywhere today; no production-sealed claim exists | Artifact labels; gap G-03 |
| Mapping honesty | Regulator mapping framed as evidence inputs, not conformity assessment | Specification Section 8 |

## 8. Main-branch fixes and updates required (Step 5a)

| Priority | Action | Vehicle | Owner | Window |
|---|---|---|---|---|
| P1 | After the canonical window closes 2026-12-31 09:00 UTC, complete and merge PR #438 to seal dossier-365, root chain-linked to dossier-364 | #438 | Supervisory workflow | 24 h |
| P1 | Land the PQC signed evidence envelope contract after review against the WORM profile | #435 | Governance engineering | 72 h |
| P1 | Merge dependency advisory remediation; restore a clean audit on main | #415 | Platform security | 7 d |
| P2 | Advance the crosswalk to revision 1166 after expert review (eu-pqc-transition, rsi-assurance) | new WP (draft diff exists) | Governance engineering | 30 d |
| P2 | Migrate the Netlify build target to the canonical gien-platform; restore preview capacity | #414 | Platform engineering | 30 d |
| P2 | Land the regulator-facing console accessibility fixes | #419 | Frontend engineering | 60 d |
| P2 | Advance the RSI Phase 0 pack and the supervisory evidence companion after expert review | #427, #425 | RSI evaluation lead | 30 d |
| P3 | Close superseded dossier PRs with cross-references | #426, #430, #434, #431 | Programme secretariat | 24 h |

Rules: no fix may re-label simulated values as production-sealed; the superseded pulls should be closed, not rebased (their content already exists on main; an open duplicate invites the fixture-deletion risk the PR #401 close-out avoided).

## 9. Recommendations and rollout plan (Step 5b)

**Next 24 hours.** Governance engineering completes PR #438 once the canonical window closes (root chain-linked to dossier-364) and holds Stage C instrumentation at its reference mark. The secretariat closes the superseded pulls. Platform security merges the dependency remediation after a clean audit and re-installs the vulnerability-analysis integration. The supervisory workflow dispatches this companion through the standing transmission manifest and records the WP ledger entry. No escalation: alert GREEN at EL-1, OSCAL delta zero, no gap-register item deteriorating.

| Horizon | Milestones | Success criteria |
|---|---|---|
| 30 days | Merge PRs #415 and #414; complete the PQC envelope review (#435); begin E1 pre-registered runs for the top RSI claims; author the CRA Article 14 cascade procedure | Clean audit on main; single Netlify target; at least one E1 claim in the readiness register |
| 60 days | Staging PQC sealing pilot (HSM dual control, Object Lock compliance mode, FIPS-validated modules, true Merkle-DAG); commission an A3 independent evaluation for the two highest-priority claims; land the accessibility fixes | First production-sealed window root countersigned by the SLH-DSA backstop; A3 engagement letter |
| 90 days | Reach E3 on at least one claim; deliver the supervisory package; rehearse the regulator workshop and sandbox submission under AI Act Article 57 | E3 register entry with upper confidence bounds; workshop rehearsal with findings dispositioned |

## 10. Probing questions: app weaknesses, UX issues, technical bottlenecks

Anchored to the standing in-depth webapp review (GIEN-OPS-APPREV, 2026-12-22, WP-199 baseline) and refreshed to the current state: P0 vehicles still open (PR #400, PR #419), provenance model landed on the platform side (WP-205 / PR #418), open queue at 96.

### 10.1 App weaknesses (data integrity and trust)

| ID | Probing question | What a credible answer must surface |
|---|---|---|
| PQ-1 | What guarantees the webapp's regimes and drills data files update when the next dossier seals — and if nothing does, who owns that gap today? | Owner and CI invariant for fixture freshness; whether PR #400 closes it |
| PQ-2 | If a regulator checked the deployed compliance export against the sealed dossier-364, would every row match — and what should the provenance line state when it does not? | Export-lineage drift; corrected provenance wording |
| PQ-3 | The Merkle inspector was pinned to dossier-318 fixtures for nine cycles; which CI invariant now guarantees inspector root equals briefing root? | The freshness invariant and its enforcement point |
| PQ-4 | After the WP-220 fixture upgrade, does any acceptance check validate values rather than shape? | Fixture codegen and value validation |
| PQ-5 | Can a regulator distinguish an expected MISMATCH (static demo) from a real integrity failure — and is there any input for which it should alarm? | Alarm semantics; inspector teaching copy |
| PQ-6 | With root_recomputable honestly false and PR #435 open, what is the verified path — and should the inspector teach offline verification until it lands? | Roadmap to a verified path; interim behaviour |

### 10.2 UX issues (accessibility and clarity)

| ID | Probing question | What a credible answer must surface |
|---|---|---|
| PQ-7 | What does a keyboard-only regulator experience in the evidence drawer — and which of focus trap, initial focus and restore does PR #419 actually fix? | Focus-management coverage; residual gaps |
| PQ-8 | What does the six-column telemetry table render like at 375 px with no scroll wrapper, and has any mobile pass run since the review? | Responsive behaviour and test evidence |
| PQ-9 | Where on every page is the data-as-of element, so a user can see fixture age when a filing runs late? | Staleness UX implementation |
| PQ-10 | The sparkline announces a range but no direction; should it state first, last and trend? | Sparkline accessibility semantics |
| PQ-11 | Is the role selector an honest radiogroup, and does the classification banner overpromise a boundary a public static site does not have? | ARIA pattern honesty; banner wording |
| PQ-12 | What does a user see at an unknown route, and does the theme persist and respect prefers-color-scheme? | Catch-all route; theme persistence |

### 10.3 Technical bottlenecks (delivery, CI and scale)

| ID | Probing question | What a credible answer must surface |
|---|---|---|
| PQ-13 | At roughly 165 lines added and one archive retained per daily fixture, when does src/data reach its maintenance limit? | Data-growth model; migration plan |
| PQ-14 | What is the total CI wall-clock across the workflows, and which of the 24 are provably dead? | Workflow audit; retirement plan |
| PQ-15 | What does a fresh clone cost with a 6.4 MB model weight and debug logs tracked, and does super-linter scan all of it on every PR? | Tracked-surface hygiene and cost |
| PQ-16 | Where is the webapp actually deployed, given the netlify.toml/next-app split and PR #414 open since 2026-12-25? | Single-deployment-target decision |
| PQ-17 | With 96 open pull requests, what is the triage cost, and which lanes are provably superseded duplicates? | Queue-triage rule; closure list |
| PQ-18 | What runs on a local component edit with no webapp test script, and which current gate would have caught the inspector regression? | Local test story; enforcing gate |

**10.4 Prioritisation.** P0 (provenance alignment, inspector un-stick, dashboard de-hardcode — PR #400 and the fixture-leg checklist) restores the honesty invariants in about one focused day; P1 (staleness element, webapp test suite, accessibility pass — PR #419) makes trust and access user-visible; P2 is the consolidation decision the landed provenance model anchors; P3 is CI and tracked-surface hygiene, made concrete by the 96-pull queue.

## 11. Template, sealing and submission readiness (Step 5c)

The daily EU companion template fixes eleven fields filled from the same sources each day (header block; Step 1 legal baseline; Step 2 aggregation; Step 3 indices; Step 4 control assessment; specifications summary; Step 5a fix list; Step 5b recommendations; probing questions; Step 5c sealing block; transmission manifest; submission certificate), which is what makes the series comparable across windows.

**Evidence sealing (simulated).** Window root chain-linked to the sealed dossier-364 root 0x7c0d4dac35d99ab094406b56daf9919e4758fe92881e765cf108ee9b9efdc248:

| Field | Value |
|---|---|
| This window root (simulated) | 0x1472c8f8f48d7ddac30899310d12daa8ae9fe15b2dfec46dabccd7cd010c6590 |
| ML-DSA-87 primary signature (simulated) | 0x16333588e7c7c681e8cc5177a7edfa843192a3a08986aaee9fdd033c65b7bc5c33faf0a92009ec3f51a4d387d3380e52 |
| Falcon-1024 high-throughput signature (simulated) | 0x16da3d7fdddea8b8d3469efbf80d9177d898ec5d7df58eba16d12d14127309f484815f9b5315c4d09092db2916f9acc7 |
| SLH-DSA backstop signature (simulated) | 0x67a6b2243d5fa49323907bd0edb4caadb3fd11110ccd6b5786db73a8da58ad3a917303717fe27c68048f4db9f99d9dd7 |
| Artefacts sealed | Companion edition only; the dossier-365 corpus is sealed by PR #438 at dispatch |

**Submission readiness.** All twelve sections complete; sealed values consistent; chain-link to dossier-364 stated; gap register and fix list consistent with the open-PR inventory. Certified submission-ready within the fictional programme, with the standing disclosure: no live telemetry or evidence verifier is connected, and no legal-compliance determination, conformity assessment, independent assurance or regulator approval is claimed or implied.

## 12. References

Primary EUR-Lex and Commission URLs re-verified at preparation (2026-12-30 22:00 UTC); repository URLs verified through the GitHub API at the same cutoff.

| Source | Reference |
|---|---|
| EUR-Lex, Regulation (EU) 2024/1689 (AI Act) | https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng |
| AI Act Service Desk, Article 51 | https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-51 |
| European Commission, AI Act framework | https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai |
| EUR-Lex, Regulation (EU) 2022/2554 (DORA) | https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng |
| EUR-Lex, Directive (EU) 2022/2555 (NIS2) | https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022L2555 |
| EUR-Lex, Regulation (EU) 2024/2847 (CRA) | https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=OJ:L_202402847 |
| EUR-Lex, Commission Recommendation (EU) 2024/1101 (PQC) | https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=OJ:L_202401101 |
| European Commission, PQC policy and roadmap | https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography |
| Repository | https://github.com/OneFineStarstuff/OneFineStarstuff.github.io (branch main) |
| Key PRs | #401 (closed unmerged), #418, #422, #433, #436, #438 (open), #435, #415, #414, #419, #400 (all open or as cited) |
| Specifications on main | GIEN_RSI_Assurance_Specification_2026-12-29.md; GIEN_PQC_WORM_Assurance_Profile_2026-12-29.md |
| Sealed baseline | GIEN_Daily_Dossier_2026-12-30.md (dossier-364) |

## Transmission manifest

| Channel | Destination | Status |
|---|---|---|
| Google Drive | Programme folder 0AIoDPGpK9GFHUk9PVA, docx + pdf pair | delivered |
| GitHub | WP-221, PR from workspace dispatch → main | delivered |
| Notion | Closing summary page for the companion edition | planned at dispatch |
| Knowledge | Projects topic baseline bullet | planned at dispatch |

*This is a fictional governance simulation with simulated data; repository facts and EU legal citations are real. Not regulatory advice.*
