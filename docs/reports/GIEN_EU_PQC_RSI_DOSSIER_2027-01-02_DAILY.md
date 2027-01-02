<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>Daily GIEN/Sentinel EU Regulatory Compliance and Systemic-Risk Dossier — 2027-01-02 (GIEN-EU-PQC-RSI-2027-01-02-DAILY, full daily close)</title>
<abstract>This regulator-ready FULL DAILY edition (document ID GIEN-EU-PQC-RSI-2027-01-02-DAILY) covers the complete 24-hour supervisory window from 2027-01-01T09:00:00Z to 2027-01-02T09:00:00Z. It covers the fictional [FICTIONAL] GIEN/Omni-Sentinel/Sentinel v2.4 research program and separates real EU legal and official technical sources (EUR-Lex, NIST CSRC) from repository-local evidence, design-only controls, unavailable production evidence, and deterministic synthetic values. No live production telemetry, authenticated deployment log, cloud WORM readback, HSM/KMS custody proof, hardware attestation quote, regulator API, or human approval was accessed. Every synthetic metric and status in this document is labeled [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].</abstract>
<content>

# 1. Executive determination

**Determination: HOLD — NOT READY FOR PRODUCTION OR REGULATORY SUBMISSION.**

This is the full daily close for the window 2027-01-01T09:00:00Z to 2027-01-02T09:00:00Z (24 h). Collection ran from about 13:55Z to 14:10Z on 2027-01-02, closing before the first commit carrying this report was created (commit timestamp 2027-01-02T14:15:54Z; the later commits in this pull request only fix review findings), against `main` at commit `5ad7882fa68b42dbfae69104225611e5f0c1b7a0`. That revision carries one post-window commit: PR #456, which merged at 09:48:54Z on 2027-01-02 and added the scheduled simulated fixture `GIEN_Daily_Dossier_2027-01-02.md` (committed 10:48:53Z). The last commit that landed inside the window is `61c7cf7` (PR #452, 2027-01-01T20:55:18Z). Everything after 09:00:00Z on 2027-01-02 is labelled post-window context; the window evidence is the state of `main` at `61c7cf7` plus GitHub telemetry timestamped inside the window. Local test runs were executed on `5ad7882`, which differs from `61c7cf7` only by the one added fixture file and its registration.

The window produced the largest single-day governance change observed in this series and still left the core enforcement gaps open:

1. **Fourteen commits landed on `main` in the window: five GitHub-created signed squash merges and nine unsigned direct pushes.** The signed merges are PR #446 (`f422a66`), PR #445 (`af5dca1`), PR #447 (`e3be9d2`), PR #451 (`61ff01d`) and PR #452 (`61c7cf7`); each carries a signature (`%G?` = `E`) that cannot be verified locally because the key is not in the local keyring. The nine unsigned commits (`0249283`, `efd859e`, `156f23c`, `9937c02`, `c4d6f13`, `1971a1f`, `8e0636e`, `d694dce`, `c3b888f`) are single-parent commits pushed directly to `main` under the owner's git identity. Seven pull requests were merged (#445, #446, #447, #449, #450, #451, #452); GitHub records the two unsigned commits `c4d6f13` and `1971a1f` as the merge commits of PRs #450 and #449 because it detected the branch content on `main` after the direct push.
2. **The active ruleset is unchanged and still enforces no merge gate.** Ruleset 3073436 "#First Ruleset" (active, last updated 2026-12-31T18:39:13+06:30, i.e. 12:09:13Z, before the window opened) carries `required_status_checks: []`, `required_approving_review_count: 0`, and one bypass actor (`actor_id` 5, RepositoryRole, `bypass_mode: always`). The nine unsigned direct pushes exercised that bypass. An in-window draft, PR #453 (opened 20:15:09Z), proposes a config-as-code replacement ruleset with a `trust-backbone` required check, one required approval and no bypass actor, together with a fail-closed validator, an evidence-envelope schema, a Rego merge policy, a Merkle evidence sealer and tests (6 files, +555 lines). It is open, draft, approved by one bot (`gstraccini`, 20:15:23Z) and blocked; it changes nothing until merged.
3. **Check rollups stay green apart from three persistent non-green contexts.** On `61c7cf7` the in-window evaluation at 20:55:23Z showed 35 SUCCESS contexts, `oscal-diff` SKIPPED, Debricked "Vulnerability analysis" ACTION_REQUIRED, and a failing Vercel commit status; after a post-window re-evaluation at 09:48Z the rollup holds 41 contexts (35 SUCCESS, 2 SKIPPED, 1 ACTION_REQUIRED, 1 PENDING Codeac, 1 NEUTRAL Codeac, 1 FAILURE Vercel). On `5ad7882` it holds 34 contexts (29 SUCCESS, `oscal-diff` SKIPPED, Debricked ACTION_REQUIRED, Vercel FAILURE, Codeac PENDING and NEUTRAL).
4. **Vercel Production failed on every attempt in the window and Preview succeeded on every attempt.** 87 deployments were created in the window: 67 Preview deployments, all SUCCESS (09:29:54Z on 2027-01-01 to 05:35:56Z on 2027-01-02); 10 Production deployments, all FAILURE (09:33:45Z on `f422a66` to 19:15:18Z on `61ff01d`); and 10 `github-pages` deployments, each superseded by a later one (state INACTIVE at collection). Two further Production failures occurred post-window at 09:48:47Z (`61c7cf7`) and 09:49:00Z (`5ad7882`); the last successful Pages deployment observed is `5ad7882` at 09:49:39Z–09:50:06Z (post-window). The Production failure root cause is `UNAVAILABLE`: no Vercel account is connected to this session and no provider build log could be obtained.
5. **GitHub reported 425 open vulnerabilities on the default branch.** The response to the 20:05Z push on 2027-01-01 stated "425 vulnerabilities on default branch (22 critical, 187 high, 183 moderate, 33 low)". That is GitHub's own count, in-window, and it is the first time a numeric breakdown has been recorded in this series. No triage, remediation or alert-endpoint readback exists; the assurance identity lacks the security-events permission.
6. **Two P0 issues were opened at 20:15Z on 2027-01-01.** Issue #454: "pqc_worm_logger.py reports S3 Object Lock COMPLIANCE success without credentials or network". Issue #455: "deployed state cannot be evidenced (Vercel production failed, Netlify preview skipped)". Both remain open with no comments. No issue was closed in the window.
7. **Local execution passed.** On the base revision `5ad7882`, before this dossier existed, `python3 tools/validate_governance_reports.py --json` returned `{"status": "passed", "validated_report_files": 15, "validated_index_files": 1, "validated_manifest_files": 1, "validated_schema_files": 1}`. On the tree of this change, with this dossier registered in the validator's report rules, the manifest and the README index, the same command returns status `passed` with `validated_report_files` 16. `python3 -m unittest discover tool_tests` ran 22 tests OK; `python3 -m pytest governance_artifacts -q` ran 11 tests passed; `python3 -m pytest tests -q` ran 249 tests passed (246 on the base revision plus three validator contract tests added by this change in `tests/test_governance_reports_contract.py`, which fail if the daily dossier rule loses a heading or if the validator accepts a document that omits one of the 17 sections; the other four tests since the R4 collection are `tests/test_eu_dossier_2027_004.py`, added in `9937c02`).
8. **Official sources re-checked on 2027-01-02.** The two NIST CSRC pages (the 2026-12-30 notice and the replacement timelines page) returned HTTP 200 at 14:07Z. The EUR-Lex ELI addresses for the AI Act, the Digital Omnibus, DORA, the DORA register RTS, NIS2, GDPR and the CRA returned HTTP 202 at the same time — an edge challenge response, not a content confirmation — so article-level content is carried from the 2027-01-01 collection recorded in the intraday edition and is not re-asserted as freshly fetched.
9. **The NIST schedule of 2026-12-30 still supersedes NIST IR 8547 and SP 800-131A, and the estate has not re-baselined.** Nine governance documents on `main` now cite IR 8547: the eight recorded in the intraday edition plus the intraday dossier itself, which cites it to record the supersession. The cryptographic roadmap still has no algorithm, key or certificate inventory; the EU roadmap's end-2026 start-of-transition date (policy guidance for Member States) passed on 2026-12-31 without one.
10. **The simulated daily fixture for this window (GIEN-DOSSIER-2027-002) is internally coherent but contradicts the repository on cryptography and enforcement.** It displays "PQC WORM: FIPS 203/204/205", "ML-DSA-87", "Falcon-1024", "SLH-DSA" signature blocks, "26 artefacts sealed", "OSCAL 1.1.2 rev 1165 crosswalk stable across 16+ regimes" and "All channels GREEN" with an "evidence quote age 12 h at seal". No ML-KEM, ML-DSA-87, Falcon or SLH-DSA implementation exists in code; the only ML-DSA code is an in-memory ML-DSA-65 test harness; no evidence quote exists; and the fixture's regime list mixes real instruments with fictional ones ("Interstellar AI Governance Accord", "Galactic Treaty Framework"). Its "Domains GREEN (80th)" line is also incoherent with the dashboard fixture merged this window (`webapp/src/data/dossier-2027-001.ts`), which gives domains 01–10 different names from the sealed dossier text.
11. **The CI trust and knowledge backbone plan is still stale against the amended AI Act.** `GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md` (WP-137, 2026-12-03) still marks Annex III obligations "LIVE — 4 months in force" at 2026-08-02 and Annex I at 2027-08-02, and its governing addendum `GIEN_BACKBONE_PLAN_EDITION2.md` (WP-153 Edition 2.0, 2026-12-06, "NORMATIVE PLAN ADDENDUM") still states at line 51 that the Article 6(1) high-risk product date is 2 August 2027. Regulation (EU) 2026/1744 moved those dates to 2027-12-02 and 2028-08-02. Neither document was corrected in this window.
12. **The independent re-performance (GIEN-EU-2027-004, in-window commit `9937c02`) raised the measured Control Effectiveness Index to 40.0% (6.0 of 15 controls) from the 20.0% (4.0 of 20) recorded by R4 earlier the same day.** It also measured completed GitHub Actions runs for its own collection window ending 16:21Z on 2027-01-01: 500 success, 90 action_required, 50 failure, 8 cancelled, 33 startup_failure (681 completed runs, 73.4% success), with the last 30 runs of the Pull Request Labeler workflow all `startup_failure`. Its score movement came from a rule change on the bypass item, not from a control improvement; this dossier records the ruleset as still carrying the `always` bypass actor and nine unsigned direct pushes as the observed behaviour.

The principal decision blockers are:

1. No authenticated production telemetry or operational feed was supplied; every index, domain, attestation, proof, ledger and panel value in this document is a simulated placeholder or not computed.
2. Vercel Production deployments fail on every attempt (10 distinct attempts in this window, all FAILURE, plus 2 further post-window attempts, also FAILURE) while Preview succeeds, and the provider log is not reachable from this session.
3. Branch protection is declared but not enforced: empty required status checks, zero required approvals, and an `always` bypass actor exercised nine times in the window by unsigned direct pushes. The proposed fix (PR #453) is unmerged and itself has no enforcement path until the ruleset is changed by a repository admin.
4. The PQC harness is an in-memory ML-DSA-65 software test using a pure-Python library; it is not a validated module, not WORM storage, and does not implement ML-KEM or SLH-DSA. A companion-repository logger still reports S3 Object Lock COMPLIANCE without credentials (issue #454).
5. NIST IR 8547 is superseded; the estate has no cryptographic bill of materials, and its planning documents and simulated fixtures still name algorithms (ML-DSA-87, Falcon-1024, SLH-DSA, FIPS 203/204/205) that no code implements.
6. OSCAL artifacts remain at 1.1.2; OSCAL 1.2.3 is a compatibility target; `Δ_OSCAL` is not computed because no reproducible normalized snapshot pair is supplied and the `oscal-diff` job runs only on pull-request events, never on main-branch pushes; there is no current, approved OSCAL SSP/assessment package: two historical assessment-results JSON drafts exist, but both remain `DRAFT-PENDING-ASSESSMENT-PLAN` with unresolved `import-ap` references; no current SSP instance has passed validation. The OSCAL 1.2.3 examples in a long-form architecture document are design material, not a validated current package.
7. RSI, StaR-MoE, RTEE/TEE attestation, GitOps, Transcript Registry, IPV, zk voting and CFE-1.0/SGR-028 materials remain fictional constructs, specifications, fixture data or prose only; no pilot, independent assurance, hardware quote or production trace exists.

# 2. Scope, window, and evidence boundary

| Field | Value |
|---|---|
| Document ID | `GIEN-EU-PQC-RSI-2027-01-02-DAILY` |
| Edition type | **FULL DAILY CLOSE** — complete 24-hour window |
| Reporting cadence | Daily 09:00 UTC supervisory window |
| Evaluation window | 2027-01-01T09:00:00Z — 2027-01-02T09:00:00Z (24 h) |
| Collection interval | 2027-01-02T13:55:00Z — 2027-01-02T14:10:00Z (UTC); closed before the first commit carrying this report, timestamped 2027-01-02T14:15:54Z (later review-fix commits follow) |
| Repository | `https://github.com/OneFineStarstuff/OneFineStarstuff.github.io` |
| Branch / revision at collection | `main` / `5ad7882fa68b42dbfae69104225611e5f0c1b7a0` |
| Last in-window revision | `61c7cf7` (PR #452, 2027-01-01T20:55:18Z) |
| Post-window commit on the revision under test | `5ad7882` — PR #456, merged 2027-01-02T09:48:54Z, committed 10:48:53Z, adds `GIEN_Daily_Dossier_2027-01-02.md` (+59/−0, 1 file). Labelled post-window throughout. |
| Companion prior edition | `docs/reports/GIEN_EU_PQC_RSI_DOSSIER_2027-01-02_INTRADAY.md` (partial window 2027-01-01T09:00Z — ~20:00Z, PR #452) |
| Supersedes | Nothing. It is the full daily close for the window the intraday edition only partly covered; it does not amend the intraday file. |
| Scheduled simulated fixture | `GIEN_Daily_Dossier_2027-01-02.md` (GIEN-DOSSIER-2027-002, WP-222), merged post-window in PR #456 |
| Classification | Public supervisory demonstration. Not legal advice, not a conformity assessment, not a filing. |
| Evidence classes | `EXTERNAL_AUTHORITATIVE_REFERENCE`, `LOCAL_EXECUTION`, `DESIGN_ONLY`, `SIMULATION_ONLY`, `UNAVAILABLE`, `NOT_CONNECTED` |
| Production telemetry | `UNAVAILABLE` |
| Authenticated deployment/provider log | `UNAVAILABLE` — Vercel connector `NOT_CONNECTED` (login required); only GitHub-posted deployment statuses were read |
| Cloud Object Lock readback | `UNAVAILABLE` |
| HSM/KMS custody evidence | `UNAVAILABLE` |
| TEE/TPM/vTPM quote | `UNAVAILABLE` |
| Independent assurance | `UNAVAILABLE` |
| CI workflow-run counts for the window | `UNAVAILABLE` in this collection (REST core API not queried for run counts; GraphQL exposes no run list). The independent in-window collection `GIEN-EU-2027-004` measured runs for its own window ending 2027-01-01T16:21Z (section 4.9). |
| Security alert counts | GitHub push response at 2027-01-01T20:05Z: 425 open vulnerabilities on the default branch (22 critical, 187 high, 183 moderate, 33 low). Per-ecosystem detail and code-scanning and secret-scanning counts `UNAVAILABLE`. |

**Evidence labels used in this document.** `EXTERNAL_AUTHORITATIVE_REFERENCE` means retrieved from an official source (EUR-Lex, NIST CSRC) on 2027-01-01 or 2027-01-02. `LOCAL_EXECUTION` means produced by a command or API call run in this collection on the stated revision. `DESIGN_ONLY` means a specification, schema, policy or contract that has not been executed against production. `SIMULATION_ONLY` means deterministic fixture output, badged **[SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]**. `UNAVAILABLE` means no permitted source settled the question. `NOT_CONNECTED` means a connector exists but is not authenticated.

All occurrences of `GIEN`, `Omni-Sentinel`, `Sentinel v2.4`, GIEN phases, GIEN control domains 01–10, GIEN-ZTAI-02, StaR-MoE, RTEE, SGR-028, CFE-1.0, Ω-GAR, fictional treaties, and fictional systemic-risk indices are **[FICTIONAL] research constructs** unless explicitly tied to a real source. They are not EU institutions, statutory obligations, certifications, supervisory approvals, or live infrastructure. No live production, model, proof, attestation or ledger feed exists in the evidence boundary.

# 3. Authoritative EU and official technical sources

This section records real sources retrieved or re-verified for this window. Applicability still depends on the actual legal entity, product, role, intended purpose, processing, jurisdiction, and competent-authority interpretation.

| Source | Relevant point for assessment | Qualification |
|---|---|---|
| [Regulation (EU) 2024/1689 — AI Act, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng) | Risk management, automatic logging, transparency, human oversight, accuracy/robustness/cybersecurity, and Annex IV technical documentation apply where the system is an AI system within the Act and the applicable risk class. | Do not infer high-risk or GPAI status from the fictional platform name. Confirm provider/deployer role, intended purpose, scope and classification. |
| [Regulation (EU) 2026/1744 — Digital Omnibus on AI, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng) | Amends Article 113 of Regulation (EU) 2024/1689: Chapter III Sections 1–3 apply from **2 December 2027** for Article 6(2)/Annex III high-risk systems and from **2 August 2028** for Article 6(1)/Annex I systems; Articles 102–110 apply from 27 July 2026; new Article 5 prohibitions and the Article 50(2) synthetic-content marking transition for systems placed on the market before 2 August 2026 apply from **2 December 2026**. | Amending regulation in force; exact scoping and transitional effects require counsel. Planning documents in this repository still carry the pre-Omnibus dates (section 9.1). |
| [Regulation (EU) 2022/2554 — DORA, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng) | ICT risk management, incident reporting, resilience testing, third-party risk; Article 28(3) requires the register of information on contractual arrangements with ICT third-party providers to be maintained and updated. | A repository is not a DORA assessment; entity-level governance and evidence are required. |
| [Commission Delegated Regulation (EU) 2024/2956 — DORA register of information RTS, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/2956/oj/eng) | Specifies the content and format of the Article 28(3) register. | Cited from the prior-window R4 collection; ELI address returned HTTP 202 (challenge) on 2027-01-02, not re-read. |
| [Directive (EU) 2022/2555 — NIS2, EUR-Lex](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng) | Management oversight, all-hazards cyber-risk measures, vulnerability handling, incident reporting, supply-chain and systemic-risk considerations. | Applicability depends on entity category, sector, size, national transposition and competent authority. |
| Commission Implementing Regulation (EU) 2024/2690 — NIS2 technical requirements | Specifies technical and methodological requirements for cyber-risk management measures. | Cited from the prior-window R4 collection; not re-fetched. |
| [Regulation (EU) 2016/679 — GDPR, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng) | Accountability, minimisation, integrity/confidentiality, security of processing, DPIAs, safeguards for solely automated decisions. | Apply only where territorial and material scope and personal-data processing are present. |
| [Regulation (EU) 2024/2847 — Cyber Resilience Act, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) | Recital 126: applies from 11 December 2027, except the reporting obligations on actively exploited vulnerabilities and severe incidents, which apply from **11 September 2026**, and the notification of conformity assessment bodies from 11 June 2026. Article 14(2): early warning within 24 hours, vulnerability or incident notification within 72 hours, and a final report: no later than 14 days after a corrective or mitigating measure is available for an actively exploited vulnerability, and no later than one month after that notification for a severe incident. | Reporting duties have been live for 113 days at the window close (11 September 2026 to 2 January 2027). Product scope, manufacturer role and reporting duty are unconfirmed for this estate. |
| [Regulation (EU) 2019/881 — Cybersecurity Act, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2019/881/oj/eng) | ENISA mandate and European cybersecurity certification framework; assurance levels and lifecycle properties. | Certification schemes do not automatically apply to this repository. |
| [Regulation (EU) 2024/1183 — eIDAS 2, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/1183/oj/eng) | Electronic identification, authentication and trust services; digital identity wallet context. | Cited from the prior-window R4 collection; not re-fetched. |
| [European Commission coordinated PQC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) | Coordinated, timely PQC migration; inventory and prioritisation of high-risk use cases. Commission policy position: Member States should start the transition by the end of 2026 and complete high-risk use cases no later than the end of 2030. | Policy roadmap addressed to Member States, not a blanket private-sector statutory deadline. The end-2026 start date is guidance, not a statutory obligation on this estate; it passed on 2026-12-31 with no inventory in this repository. |
| [European Commission PQC policy page](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography) | EU migration planning and Member State coordination context. | Planning context, not a conformity certificate. |
| [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) | Key encapsulation / key-establishment primitive. | Technical standard, not EU law; not implemented in this repository. |
| [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) | Digital-signature primitive. | Technical standard; a pure-Python library call is not a validated module or production evidence. |
| [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) | Stateless hash-based digital-signature primitive. | Technical standard; not implemented in this repository. |
| [NIST CSRC news, 30 December 2026 — Accelerating Cryptographic Algorithm Transition Timelines](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition) | Follow-up joint statement by ODNI, ONCD, NSA, CISA and NIST on PQC; revised transition schedule that supersedes SP 800-131A and NIST IR 8547. | HTTP 200 re-verified 2027-01-02T14:07Z. Technical standard-setting, not EU law. |
| [NIST Crypto Transitions — timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) | Last updated 30 December 2026. Machine-readable status files: `crypto-status.json` (dataset version 0.1.0, schema 0.3.0) and `crypto-status-transitions.csv`. Cites Executive Order 14412 "Securing the Nation Against Advanced Cryptographic Attacks". | HTTP 200 re-verified 2027-01-02T14:07Z. |

## 3.1 NIST transition acceleration of 30 December 2026 and its effect on this estate

The notice, the replacement timelines page, and the machine-readable status file were fetched on 2027-01-01 and the two pages were re-verified HTTP 200 on 2027-01-02; they agree on the following schedule:

- **Now (as of 2026-12-30):** elliptic-curve algorithms on curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated** — migrate off them now. Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are **disallowed**.
- **After 2027-12-31:** those ECC curves are **disallowed** for signature generation, except for legacy verification of existing signatures and recomputation of keys for already-protected information. The transition table also allows an algorithm whose signature-generation use is disallowed to remain one component of a dual signature when the other component is approved (ML-DSA is approved).
- **After 2028-12-31:** other quantum-vulnerable public-key algorithms, including RSA and P-384 and larger curves, become **deprecated**.
- **After 2032-12-31:** quantum-vulnerable algorithms are planned to be **generally disallowed**.
- The page states these statuses and dates **supersede SP 800-131A and NIST IR 8547**, and cites Executive Order 14412.

Effect on this estate, recorded plainly:

| Observation | Evidence class | Consequence |
|---|---|---|
| Nine governance documents on `main` cite NIST IR 8547: `GIEN_Daily_Dossier_2026-12-05_R1.md`, `GIEN_Daily_Dossier_EU_Compliance_2027-01-01.md`, `GIEN_Daily_Dossier_EU_Compliance_2027-01-01_R3.md`, `GIEN_PQC_STANDARDS_ADDENDUM.md`, `GIEN_SENTINEL_V24_UNIFIED_GOVERNANCE_ARCHITECTURE_2026_2035.md`, `docs/reports/NAVIGATING_AI_SAFETY_GLOBAL_GOVERNANCE_SENTINEL_V24.md`, `docs/reports/SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035.md`, `docs/reports/SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035_EDITION_2.md`, and `docs/reports/GIEN_EU_PQC_RSI_DOSSIER_2027-01-02_INTRADAY.md` (the last cites it to record the supersession). | `LOCAL_EXECUTION` (git grep on `5ad7882`) | Superseded standard still cited in governance documents; must be re-baselined to the 2026-12-30 schedule. |
| `governance_artifacts/kafka/pqc_worm_logger_v2.py` docstring names "hybrid Ed25519 + ML-DSA signatures" as out of scope. | `LOCAL_EXECUTION` | The hybrid design must be re-reviewed: Ed25519 is deprecated now and standalone Ed25519 signature generation is disallowed after 2027-12-31 except for legacy verification. NIST still allows a disallowed-generation algorithm as one component of a dual signature alongside an approved algorithm such as ML-DSA, so Ed25519 + ML-DSA is not prohibited; excluding Ed25519 from new profiles is this dossier's conservative choice, and the docstring should state which policy applies. |
| No cryptographic bill of materials, no algorithm inventory, no key/certificate inventory. | `UNAVAILABLE` | The EU roadmap's end-2026 start-of-transition date (inventory and prioritisation of high-risk use cases) is policy guidance for Member States, not a statutory deadline on the estate; it passed on 2026-12-31 with no inventory here. |
| ML-KEM (FIPS 203) and SLH-DSA (FIPS 205) are not implemented; ML-DSA-65 exists only as a pure-Python local harness. | `LOCAL_EXECUTION` / `DESIGN_ONLY` | The estate has no production post-quantum primitive in any direction, while the simulated fixture for this window displays FIPS 203/204/205 and ML-DSA-87. |

# 4. Repository and DevSecOps evidence

All times are UTC. Sources: git history and signature status on the local clone at `5ad7882`; GitHub GraphQL and REST responses retrieved 13:55Z–14:10Z on 2027-01-02, before the first commit carrying this report was created at 14:15:54Z; GitHub's push response of 2027-01-01T20:05Z recorded in the intraday collection.

## 4.1 Commit ledger for the window (14 commits on `main`)

| Time (committer) | Commit | Subject | Signature | Landing path |
|---|---|---|---|---|
| 2027-01-01T09:33:37Z | `f422a66` | WP-220 GIEN-DOSSIER-2027-001 (#446) | `E` (signature present, unverifiable locally) | GitHub squash merge of PR #446 |
| 2027-01-01T10:09:07Z | `af5dca1` | EU dossier Rev 2: live evidence, fixture-driven dashboard, RSI claim-lifecycle gate (#445) | `E` | GitHub squash merge of PR #445 |
| 2027-01-01T13:40:37Z | `e3be9d2` | WP-222 webapp fixtures 2027-001 (#447) | `E` | GitHub squash merge of PR #447 |
| 2027-01-01T15:59:13Z | `0249283` | GIEN-EU-2027-002 intraday R3 dossier | `N` unsigned | Direct push to `main` |
| 2027-01-01T16:01:18Z | `efd859e` | R3 gate outcome | `N` unsigned | Direct push to `main` |
| 2027-01-01T16:32:17Z | `156f23c` | R4 dossier, README, `gienData.ts`, assurance requirements | `N` unsigned | Direct push to `main`; tree-identical to PR #449 branch commit `ae69580` |
| 2027-01-01T16:32:17Z | `1971a1f` | R4 corrections | `N` unsigned | Direct push to `main`; recorded by GitHub as the merge commit of PR #449 |
| 2027-01-01T16:32:25Z | `9937c02` | R4 independent collection, `gien-platform` CI workflow and test | `N` unsigned | Direct push to `main`; same change as PR #450 branch commit `37df525` |
| 2027-01-01T16:32:25Z | `c4d6f13` | `gien-platform/package-lock.json` (lockfile guard) | `N` unsigned | Direct push to `main`; recorded by GitHub as the merge commit of PR #450 |
| 2027-01-01T16:32:45Z | `8e0636e` | README canonical declaration | `N` unsigned | Direct push to `main` |
| 2027-01-01T16:41:06Z | `d694dce` | 2026-12-06 GIEN supervisory dossier and unified suite index | `N` unsigned | Direct push to `main` |
| 2027-01-01T16:46:21Z | `c3b888f` | 2027-01-01 EU PQC RSI daily dossier | `N` unsigned | Direct push to `main` |
| 2027-01-01T19:15:10Z | `61ff01d` | Record verified PQC assurance test in daily dossier (#451) | `E` | GitHub squash merge of PR #451 |
| 2027-01-01T20:55:18Z | `61c7cf7` | Add GIEN-EU-PQC-RSI-2027-01-02-INTRADAY partial-window dossier (#452) | `E` | GitHub squash merge of PR #452 |

Signature status is git's `%G?` field on the local clone: `E` means a signature is present but cannot be verified locally because the signing key is not in the local keyring, so this dossier makes no claim that those five signatures are valid; `N` means no signature. The ledger reconciles as 14 = 5 GitHub-created squash merges (signature present, unverifiable locally) + 9 unsigned single-parent direct pushes. Committer timestamps are shown because four of the nine direct pushes (`156f23c`, `1971a1f`, `9937c02`, `c4d6f13`) carry author timestamps earlier than their committer timestamps, by between 10 seconds and about 16 minutes; the committer time is when the commit landed on `main`.

Changed paths by commit: #445 touched 27 files (+1443/−173) including `scripts/eu_dossier_risk_model.py`, `scripts/rsi_claim_lifecycle.py`, `docs/rsi/examples/claim_register.json`, four new tests and ten webapp files; #446 added `GIEN_Daily_Dossier_2027-01-01.md` (+115); #447 added `webapp/src/data/dossier-2027-001.ts` and `evidence-2027-001.ts` and touched 7 more webapp files (+180/−23); #451 touched the 2027-01-01 daily dossier, `RUNNABLE_ASSURANCE.md` and `run_runnable_assurance.sh` (+22/−16); #452 added the intraday dossier and registered it in the validator, manifest and README (+614/−1); the nine direct pushes added the R3 and R4 dossiers, the independent R4 dossier, the 2026-12-06 dossier, the unified suite index, `tests/test_eu_dossier_2027_004.py`, `gien-platform/package-lock.json`, and modified `.github/workflows/gien-platform-ci.yml`, `README.md`, `gien-supervisory-brief/src/data/gienData.ts`, `requirements.txt`, `requirements-dev.txt` and two validator-output artifacts.

## 4.2 Pull request and issue ledger for the window

| PR / issue | Action | Time | Detail |
|---|---|---|---|
| #445 | Created 09:29:44Z, merged 10:09:08Z | in window | EU dossier 2027-01-01 Rev 2, 27 files, +1443/−173. |
| #446 | Created 09:33:32Z, merged 09:33:38Z | in window | WP-220 GIEN-DOSSIER-2027-001, +115/−0. |
| #447 | Created 13:36:33Z, merged 13:40:38Z | in window | WP-222 webapp fixtures 2027-001, 9 files, +180/−23. |
| #448 | Opened 13:41:51Z, **still open** | in window | WP-223 "Add the PQC signed evidence envelope contract", head `wp-223-pqc-evidence-envelope` at `b31a0114`, 14 files, +1839/−2, not draft, updated 13:48:10Z, no review decision, merge state UNKNOWN. Design-only contract; no production signer. |
| #449 | Created 16:17:07Z, merged 16:32:19Z | in window | EU compliance dossier R4; `mergeCommit` `1971a1f` is an unsigned direct push, not a GitHub-created merge. |
| #450 | Created 16:28:39Z, merged 16:32:26Z | in window | EU compliance dossier and CI governance lockfile; `mergeCommit` `c4d6f13` is an unsigned direct push. |
| #451 | Created 16:48:56Z, merged 19:15:12Z | in window | "Record verified PQC assurance test in daily dossier", +22/−16, 3 files; bot reviews only, no human approval recorded. |
| #452 | Created 20:06:54Z, merged 20:55:19Z | in window | Intraday dossier GIEN-EU-PQC-RSI-2027-01-02-INTRADAY, registered in validator, manifest and README (+614/−1, 4 files); `reviewDecision` APPROVED after the owner replied to bot threads. |
| #453 | Opened 20:15:09Z, **open draft** | in window | "ci: add branch ruleset contract, evidence envelope schema and Merkle evidence sealer", head `ci/trust-backbone-contract-2027-01-02` at `f66cb37b`, 6 files, +555/−0; `gstraccini` APPROVED 20:15:23Z; `reviewDecision` APPROVED; merge state BLOCKED. |
| #220 | Closed unmerged 19:09:49Z | in window | Superseded; the owner noted `main` already carries exactly one title/abstract/content wrapper per file. |
| #438 | Closed unmerged 14:30:45Z | in window | WP-219 GIEN-DOSSIER-2026-365. |
| #454 | Opened 20:15:37Z | in window | P0: "pqc_worm_logger.py reports S3 Object Lock COMPLIANCE success without credentials or network". Open, no comments. |
| #455 | Opened 20:15:54Z | in window | P0: "deployed state cannot be evidenced (Vercel production failed, Netlify preview skipped)". Open, no comments. |
| #158 | Updated 19:09:58Z | in window | "FIX: Governance report manifest has 7 unexpected entries without required XML tags" — still open. |

Totals at collection: 435 pull requests ever, 85 open (20 draft), 21 issues ever, 15 open, 0 issues closed in the window, 2 issues opened in the window. Nine PRs were created and seven merged in the window. The nine commits that were direct pushes, two of which GitHub later recorded as merge commits (#449, #450), are the reason the window shows seven merged PRs but only five GitHub-created signed commits.

PR #453 content, as proposed (unmerged, `DESIGN_ONLY`): `rulesets/main.ruleset.json` (46 lines; active ruleset `main-trust-backbone` on `refs/heads/main`, `required_status_checks: [{context: "trust-backbone"}]` with strict policy, `required_approving_review_count: 1`, code-owner review, last-push approval, review-thread resolution, squash-only merges, and — per its description — no bypass actors); `scripts/validate_ruleset.py` (79 lines; fail-closed validator that exits non-zero if required checks are empty, approvals are below the minimum, any bypass actor exists, enforcement is not active, or deletion / non-fast-forward rules are missing); `schemas/evidence-envelope.schema.json` (113 lines, JSON Schema Draft 2020-12); `policies/trust_backbone.rego` (70 lines; Rego v1, default deny, requires non-empty required checks, at least one approval, zero bypass actors, verified provenance, SBOM present, valid OSCAL, consistent cross-references, approved PQC parameters, WORM status `COMMITTED`, deployment smoke `PASS`; its header states it was structurally checked only, no OPA binary in the build environment); `scripts/evidence_bundle.py` (144 lines; deterministic Merkle sealer with domain-separated SHA-256 leaves and nodes, sorted paths, odd-level self-pairing); `tests/test_trust_backbone_contracts.py` (103 lines). PR #453 is the first in-window artifact that turns the ruleset gap into a testable contract, but a ruleset file in a pull request does not change repository settings: the live ruleset remains 3073436 as read in section 4.5.

## 4.3 Check rollups (GraphQL, at collection)

| Revision | Contexts | SUCCESS | SKIPPED | ACTION_REQUIRED | FAILURE | PENDING | NEUTRAL |
|---|---:|---:|---:|---:|---:|---:|---:|
| `61c7cf7` (last in-window commit), rollup at collection | 41 | 35 (31 checks + 4 statuses) | 2 (`oscal-diff` twice: 20:55:23Z in-window and 09:48:45Z post-window) | 1 (Debricked "Vulnerability analysis") | 1 status (Vercel, 09:48:46Z) | 1 (Codeac analyze results) | 1 (Codeac Code Quality) |
| `5ad7882` (post-window main) | 34 | 29 (25 checks + 4 statuses) | 1 (`oscal-diff`) | 1 (Debricked "Vulnerability analysis") | 1 status (Vercel, 09:49:00Z) | 1 (Codeac analyze results, 09:54:09Z) | 1 (Codeac Code Quality) |

On `61ff01d` (PR #451) the intraday edition recorded 33 SUCCESS, `oscal-diff` SKIPPED, Debricked ACTION_REQUIRED and Vercel FAILURE. The passing contexts on `61c7cf7` and `5ad7882` include `run-lint`, `validate-governance-artifacts`, `governance-gates`, `determinism`, `crosswalk`, `reproducible-build`, `e2e`, `release-gate`, `report-build-status`, `deploy`, CodeQL for actions / go / javascript-typescript / python, `runnable-assurance`, `build` and `test` jobs, and the status contexts DeepSource JavaScript / Python / Shell, GStraccini Checks, Socket Security and pre-commit.ci. The three persistent non-green contexts are structural: `oscal-diff` is SKIPPED on these main-branch commits because its job in `.github/workflows/gien-trust-gates.yml` carries `if: github.event_name == 'pull_request'`, so it never runs on a push event (the job builds its own base/head snapshots; pull-request runs were not collected here, so this is an event-type skip, not evidence that a snapshot pair was missing); Debricked's "Vulnerability analysis" is a repository-wide broken installation recorded as pre-existing; and the Vercel commit status mirrors the Production deployment failure.

## 4.4 Deployment ledger for the window (GitHub Deployments API via GraphQL)

| Environment | Count in window | Result | Window span |
|---|---:|---|---|
| Vercel Preview | 67 | 67 SUCCESS | 2027-01-01T09:29:54Z (PR #445 head) → 2027-01-02T05:35:56Z |
| Vercel Production | 10 | **10 FAILURE** | 2027-01-01T09:33:45Z (`f422a66`) → 2027-01-01T19:15:18Z (`61ff01d`) |
| github-pages | 10 | deployed, then superseded (state INACTIVE at collection) | 2027-01-01T09:34:43Z (`f422a66`) → 2027-01-01T20:55:56Z (`61c7cf7`) |

Production failures, in order: 09:33:45Z `f422a66` (#446), 10:09:14Z `af5dca1` (#445), 13:40:43Z `e3be9d2` (#447), 15:59:20Z `0249283`, 16:01:26Z `efd859e`, 16:32:25Z `1971a1f`, 16:32:32Z `c4d6f13`, 16:32:53Z `8e0636e`, 16:41:23Z `d694dce`, 19:15:18Z `61ff01d` (#451). Production did not trigger on `156f23c`, `9937c02`, `c3b888f` or `61c7cf7`. The failure at 19:15:18Z points at `https://v0-one-fine-starstuff-github-n9y2fyb6m.vercel.app`, the same alias reported for the prior-window failure at 16:41:23Z. Post-window, Production failed twice more (09:48:47Z on `61c7cf7`, 09:49:00Z on `5ad7882`), and the last Pages deployment in the observed series is `5ad7882`, ACTIVE, 09:49:39Z–09:50:06Z.

Every Vercel Production deployment observed from the start of this window to the post-window cut-off at 14:00Z on 2027-01-02 failed — 12 distinct attempts: the 10 in-window failures listed above plus the 2 post-window failures (the intraday observations at 16:41:23Z and 19:15:18Z are two of the in-window ten and are not counted a second time) — while every Preview deployment in the same period succeeded. The pattern points to the Production build configuration (build command, output directory, environment binding or root directory) rather than to the source tree, but that is an inference from status alone: the Vercel build log, the project's Production settings and the environment variable set are `UNAVAILABLE` because the Vercel connector requires login and no provider token is present in this session. Issue #455 records the same gap.

## 4.5 Branch protection and ruleset configuration against observed behaviour

Ruleset 3073436 "#First Ruleset" is the only ruleset on the repository; it is active and was last updated 2026-12-31T18:39:13+06:30 (12:09:13Z), before the window opened. Its rules are: deletion, non-fast-forward, creation, update, required linear history, required signatures, pull request, code scanning (CodeQL), code quality, Copilot code review, code coverage and required status checks. The operative settings, read at collection on 2027-01-02:

| Setting | Value | Effect |
|---|---|---|
| `required_status_checks.required_status_checks` | `[]` | No status check is required to merge; the 35 passing contexts on `61c7cf7` are informational. |
| `strict_required_status_checks_policy` | `true` | Vacuous while the list is empty. |
| `do_not_enforce_on_create` | `true` | Creation bypasses. |
| `required_approving_review_count` | `0` | No human approval is required; PR #451 and PR #452 merged on bot reviews and owner replies. |
| `require_code_owner_review` | `true` | Vacuous without a required reviewer count and without a CODEOWNERS file. |
| `require_last_push_approval` | `true` | Vacuous at zero approvals. |
| `dismiss_stale_reviews_on_push` | `true` | Applies to bot reviews. |
| `required_review_thread_resolution` | `true` | The only PR-side rule with real effect in the window. |
| `bypass_actors` | one entry: `actor_id` 5, `actor_type` RepositoryRole, `bypass_mode` `always` | The repository-role actor can bypass every rule at will; nine unsigned direct pushes in the window exercised this. |

Finding: the ruleset expresses the right intent and enforces nothing that matters at merge time. The gap was recorded in the 2027-01-01 daily dossier and again in the intraday edition; it was not remediated in this window. The independent re-performance (GIEN-EU-2027-004) scored the bypass item at 0.5 because it could not reproduce a bypass in its own test; the ruleset JSON read here still lists the `always` bypass actor, and nine unsigned commits landed directly on `main` inside this window against an active `required_signatures` rule, which is consistent with the bypass being exercised by the repository admin role. PR #453 proposes a ruleset with no bypass actor; until a repository admin applies it, the observed state stands.

## 4.6 API availability and collection limits

| Resource | Result | Handling |
|---|---|---|
| GraphQL repository, commits, PRs, deployments, check contexts, issues, search | Available | Used for sections 4.1–4.5 |
| REST rulesets | Available | Ruleset 3073436 read at collection |
| REST `actions/runs` | Not queried in this collection | Window CI run counts `UNAVAILABLE`; the independent in-window collection measured its own window (section 4.9) |
| REST Dependabot, code-scanning and secret-scanning alerts | Not re-queried; prior collection returned HTTP 403 "Resource not accessible by integration" and rate limit | Per-ecosystem detail `UNAVAILABLE`; the only numeric signal is GitHub's own push response at 2027-01-01T20:05Z: 425 open vulnerabilities (22 critical, 187 high, 183 moderate, 33 low) |
| Vercel MCP | Login required; no token in environment | `NOT_CONNECTED`; only GitHub-posted deployment statuses used |
| EUR-Lex ELI pages | HTTP 202 at 14:07Z on 2027-01-02 (edge challenge) | Content carried from the 2027-01-01 collection; not re-asserted as freshly fetched |
| NIST CSRC pages | HTTP 200 at 14:07Z on 2027-01-02 | Re-verified |
| Releases | None | No release or tag evidence in the window |

## 4.7 Local execution in this window

| Command | Result | Evidence class | Supervisory meaning |
|---|---|---|---|
| `python3 tools/validate_governance_reports.py --json` on base `5ad7882` | `{"status": "passed", "validated_report_files": 15, "validated_index_files": 1, "validated_manifest_files": 1, "validated_schema_files": 1}` | `LOCAL_EXECUTION` | Base-only run: `5ad7882` predates this dossier, so this run did not validate it |
| `python3 tools/validate_governance_reports.py --json` on the tree of this change | `{"status": "passed", "validated_report_files": 16, "validated_index_files": 1, "validated_manifest_files": 1, "validated_schema_files": 1}` | `LOCAL_EXECUTION` | Repository wrapper-tag and required-anchor validation with this dossier registered in the validator's report rules, the manifest and the README index |
| `python3 -m unittest tool_tests.test_validate_governance_reports` | 22 tests OK | `LOCAL_EXECUTION` | Focused validator assurance |
| `python3 -m unittest discover tool_tests` | 22 tests OK | `LOCAL_EXECUTION` | No manifest-count regression |
| `python3 -m pytest governance_artifacts -q` | 11 passed in 1.51 s | `LOCAL_EXECUTION` | 7 ML-DSA-65 harness tests (`test_pqc_worm_logger_v2.py`) plus 4 SARA/ACR routing tests |
| `python3 -m pytest tests -q` on the base `5ad7882` | 246 passed in 4.55 s | `LOCAL_EXECUTION` | Base run; the 4 tests added since the R4 collection are `tests/test_eu_dossier_2027_004.py` (added in `9937c02`) |
| `python3 -m pytest tests -q` on the tree of this change | 249 passed | `LOCAL_EXECUTION` | Adds `tests/test_governance_reports_contract.py`: the daily dossier rule lists 17 headings and removing any one of them fails validation |
| `git log --format=%G?` over the 14 in-window commits | 5 `E` (signature present, key unavailable locally), 9 `N` | `LOCAL_EXECUTION` | Nine unsigned direct pushes; the five `E` signatures are unverifiable locally and not claimed as valid |
| `git grep -l 8547` over tracked Markdown, Python, TypeScript, JSON, YAML | 9 governance files | `LOCAL_EXECUTION` | Superseded NIST IR 8547 still cited |
| `git ls-files` for `vardata/` and `var/log/` | 0 tracked files | `LOCAL_EXECUTION` | The R4 finding that `vardata/` and `var/log/` were tracked no longer reproduces on `5ad7882`; no in-window commit removed them, so the change predates the window or the finding was path-specific |
| `grep -rIlE "^kind: (Deployment\|StatefulSet\|DaemonSet\|Application\|Kustomization)"` over YAML | No matches | `LOCAL_EXECUTION` | No Kubernetes or GitOps workload manifests |
| `grep -rIl "system-security-plan\|assessment-results"` under `governance_artifacts` | No matches | `LOCAL_EXECUTION` | No OSCAL SSP or assessment-results instance |

## 4.8 Required evidence package for the next window

The next run should attach authenticated CI run IDs and counts for the window, the Vercel Production build log and project settings for the failing deployments, the 425 reported vulnerabilities triaged by severity and ecosystem, artifact digests, signed evidence envelopes, Object Lock configuration and readback receipts, key custody and rotation records, independent verifier output, hardware attestation quotes, OSCAL source snapshots with a completed `oscal-diff` run, OPA decision logs, RSI claim manifests, and human approval records. Each item must carry source, revision, UTC timestamp, freshness, schema version, signer identity, verification result and retention policy.

## 4.9 Independent in-window re-performance (GIEN-EU-2027-004)

Commit `9937c02` added `GIEN_Daily_Dossier_EU_Compliance_2027-01-01_R4_Independent.md` (GIEN-EU-2027-004, collected independently at 2027-01-01 16:20Z) and `tests/test_eu_dossier_2027_004.py`, a guard that recomputes the dossier's arithmetic from `scripts/eu_dossier_risk_model.py`. Its measured findings, recorded here as in-window repository evidence and not re-performed:

| Measure | Value | Note |
|---|---|---|
| Control Effectiveness Index | 6.0 / 15 = **40.0%** | Up from 36.7% in R3 and the 20.0% (4.0/20) recorded by R4 earlier the same day; the rise came from moving the bypass item to 0.5 when the bypass could not be reproduced in its test, not from a control improvement. Governance remains the weakest domain. |
| Completed GitHub Actions runs, window ending 2027-01-01T16:21Z | 500 success, 90 action_required, 50 failure, 8 cancelled, 33 startup_failure (681 completed; 1 in progress and 1 pending excluded) | 73.4% success, 26.6% non-success |
| Pull Request Labeler workflow | Last 30 runs, 03:45Z–16:17Z, all `startup_failure` | Cause unknown after eliminating three hypotheses; platform-side permission or policy suspected |
| Open pull requests at 16:20Z | 86, of which 19 draft; oldest #166 from 2026-10-16 (77 days) | Now 85 open, 20 draft |
| EUR-Lex ELI resolution at 16:24Z | HTTP 200 for each cited ELI address | Reachability only |
| Crosswalk | rev 1165, 18 regimes; OSCAL documents at 1.1.2; `Δ_OSCAL` 0 across 40 revisions (claimed, not reproduced) | A revision number is not a diff result |

# 5. Systemic-risk telemetry indices and GIEN index analysis

Real systemic-risk metrics are **not computed**. No production telemetry, model-drift feed, proof-liveness feed, attestation feed or ledger feed exists in the evidence boundary. Every number in this section is **[SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]**, non-forecast, uncalibrated and non-probabilistic, and must not be used for regulatory capital, safety, release or supervisory decisions.

## 5.1 Three coexisting simulated series

The repository carries three unconnected synthetic series that use different scales, different definitions and the same index names. None is a measurement, and they must not be averaged, compared or plotted on one axis.

| Series | Where it lives | Scale and values for this window | Status |
|---|---|---|---|
| A. Repository assurance display proxy | Section 5.2 of this dossier, carried forward unchanged from the 2027-01-01 daily close | 0–100; `SRI-RepoDemo` 70.8, `S_sys` 70.8, `G-SRI` 68.4, `C-SRI` 73.2, `CGR-I` 66.5, `CCR-I` 74.1, `G-SRI-VII` 69.7, `A-SRI` 64.8, `P-SRI` 76.0, `p(doom)` 0.071, `p(doom)_kernel` 0.052 | `SIMULATION_ONLY` |
| B. Daily fixture for this window | `GIEN_Daily_Dossier_2027-01-02.md` (GIEN-DOSSIER-2027-002, WP-222), merged post-window in PR #456 | Mixed fixture scales: `S_sys` as a 0–1 fraction, `G-SRI` on a 0–100 point scale, `p(doom)` as a percentage, `Δ_drift` in σ, counts elsewhere; `S_sys` 0.131 (−0.1, new epoch low), `G-SRI` 21.4 (−0.1, new epoch low, 78th improving of last 79), `p(doom)` 0.05% held at kernel floor, `p(doom)_kernel` 0.05% steady, `Δ_drift` 0.0σ (65th window inside ±0.1σ), `Δ_OSCAL` 0 (rev 1165), domains GREEN 80th, TEE 52/52 at 99.7%, zkML 99.5% / p99 3.4 s / DI 0.955, TLA+ rev 1224 (94/94), GitOps 219/219, Transcript Registry 499, IPV 0 open (4,641 cumulative), ledger root `0x4b633aff…` chained to `0xfdbcf098…` | `SIMULATION_ONLY` |
| C. Deterministic risk model | `scripts/eu_dossier_risk_model.py` over `FIXTURE_365` | 0–20 weighted composite; sub-indices C-SRI 12.0, G-SRI-VII 24.2, A-SRI 15.2, P-SRI 10.5, CGR-I 15.0, CCR-I 13.6, each delta −0.1, equal weights, composite 15.0833, band GREEN (rule: composite < 20.0); headline `S_sys` 0.133, `G-SRI` 21.6, `p(doom)` 0.05%, `Δ_drift` 0.0σ, `Δ_OSCAL` 0 | `SIMULATION_ONLY` |

The same index name therefore takes three values in one dossier: `S_sys` is 70.8 in series A, 0.131 in series B and 0.133 in series C; `G-SRI` is 68.4, 21.4 and 21.6. The script was modified in-window by commit `0249283` (R3 dossier); its composite over `FIXTURE_365` remains 15.0833, as recomputed by the R4 independent collection. Consolidating on one versioned, labelled methodology is a P1 remediation item (section 11).

## 5.2 Display-only index table (series A, carried forward unchanged)

| Metric | Display value | Status and interpretation |
|---|---:|---|
| `SRI-RepoDemo` | 70.8 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; engineering-priority proxy only. |
| `S_sys` | 70.8 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; no operational systemic-risk telemetry. |
| `G-SRI` | 68.4 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; fictional governance-priority display. |
| `C-SRI` | 73.2 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; fictional cryptographic-control display. |
| `CGR-I` | 66.5 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; fictional control-governance display. |
| `CCR-I` | 74.1 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; fictional cryptographic continuity display. |
| `G-SRI-VII` | 69.7 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; fictional phase display. |
| `A-SRI` | 64.8 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; fictional assurance maturity display. |
| `P-SRI` | 76.0 / 100 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; fictional PQC readiness-priority display. |
| `p(doom)` | 0.071 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; scenario label, not a probability estimate or forecast. |
| `p(doom)_kernel` | 0.052 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]; scenario label, not a probability estimate or forecast. |
| `Δ_drift` | NOT COMPUTED | No signed model or data telemetry feed. The fixture values 0.0σ (2027-02) and +0.01σ (2027-01) are placeholders. |
| `Δ_OSCAL` | NOT COMPUTED | No reproducible timestamped normalized snapshot pair is committed; the `oscal-diff` context was SKIPPED on the main-branch commits `61ff01d`, `61c7cf7` and `5ad7882` because that job runs only on `pull_request` events. |

## 5.3 Formula and inputs behind the display proxy

`SRI-RepoDemo = 100 × (0.15F + 0.20D + 0.30P + 0.20R + 0.15O)`, inputs bounded 0–1: `F = 0.05` (local workflow/run evidence incomplete for the window — not a failure rate), `D = 0.80` (authenticated deployment evidence unavailable — an availability penalty, not an outage measurement; this window adds ten failed Production deployments to the rationale), `P = 0.95` (production PQC/WORM not evidenced), `R = 0.75` (RSI plan-only), `O = 0.70` (OSCAL artifacts at 1.1.2 and no normalized diff pair). Result 70.75, displayed 70.8. The inputs were not re-scored in this window: changing them would create a second methodology inside one day without change control. They remain the 2027-01-01 close values.

## 5.4 OSCAL diffs

`Δ_OSCAL` is **NOT COMPUTED** in this window. `scripts/oscal_diff.mjs` requires two reproducible normalized source snapshots with revisions and regime/control sets; none was supplied. The `oscal-diff` CI context was SKIPPED on `61ff01d`, on `61c7cf7` (in-window at 20:55:23Z and again post-window at 09:48:45Z) and on `5ad7882`. Those are main-branch push commits, and the job is conditioned on `pull_request` events, so the skip reflects the event type; pull-request runs of the job were not collected here. Either way no diff output exists in the evidence. Catalog files carrying versions `2.4.0` and `2.4.1` are not a semantic OSCAL diff. The fixture's "Δ_OSCAL 0, rev 1165" is a placeholder; the R4 collection recorded rev 1165 and 18 regimes as real crosswalk state, and the R4 independent collection recorded the same, but a crosswalk revision number is not a diff result. The fixture's own "weekly aggregation" section also reports a `Δ_OSCAL` of 0 with no snapshot identifiers.

## 5.5 Interpretation

The display indicates assurance-priority work, not harm, failure, compliance or future risk. It must be retired or replaced by a governed model only after metric definitions, data lineage, calibration, uncertainty, independent validation and change control are approved. No numeric value in this section is a live measurement.

# 6. Control domains 01–10, GIEN-ZTAI-02, OSCAL and OPA control-status assessment

## 6.1 Simulated domain display for this window (GIEN-DOSSIER-2027-002)

| Domain | Display | Status |
|---|---|---|
| 01 Monetary & Compute Stability | GREEN, 80th consecutive all-GREEN window; CP GREEN 79th; alert GREEN EL-1 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 02 Constitutional Verification | GREEN; TLA+ rev 1224 (94/94) | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 03 Zero-Trust Infrastructure | GREEN; TEE 52/52 at 99.7% | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 04 zkML Assurance | GREEN; zkML 99.5% held, p99 3.4 s, DI 0.955 (80th compliant) | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 05 PQC WORM Ledger | GREEN; FIPS 203/204/205, zero ledger gaps, frozen Merkle root | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 06 OSCAL Crosswalk | GREEN; OSCAL 1.1.2 rev 1165, "16+ regimes" | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 07 Supervisory Digital Twin | GREEN; Panels 13–15, 1,597 checks, REPLAY-RB-2027-002 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 08 Transcript & Intervention Registry | GREEN; Transcript Registry 499 held; IPV 0 open (4,641 cumulative) | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 09 Early Warning & Alerts | GREEN, alert GREEN EL-1 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 10 Ω-GAR Long-Horizon | GREEN; CESI 0.592, UCSI 0.762, UCI 0.788, CDS 0.072, Infinity Pillar 99% held | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| GIEN-ZTAI-02 vulnerability remediation | 79th closed window at 100% | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |

The fixture displays all ten domains GREEN and a 100% closed ZTAI-02 remediation window. The measured picture is the opposite. The R4 collection of 2027-01-01 recorded a Control Effectiveness Index of 20.0% (4.0 of 20 controls; governance 14.3%, DevSecOps 21.4%, cryptography 25.0%); the independent re-performance GIEN-EU-2027-004 raised that to 40.0% (6.0 of 15) by scoring the bypass item at 0.5 when it could not reproduce the bypass, not because any control improved, and it kept governance and cryptographic controls as the weakest areas. Against a repository with 425 reported open vulnerabilities (22 critical), no CBOM, no ML-KEM, no SLH-DSA, no attestation quote and a Production deployment path that fails on every attempt, a "79th closed window at 100%" for vulnerability remediation cannot be read as a description of this repository.

## 6.2 Domain taxonomy conflict introduced in this window

The sealed dossier text (`GIEN_Daily_Dossier_2027-01-01.md` and the 2026-12-30 edition) names the ten domains: 01 Monetary & Compute Stability, 02 Constitutional Verification, 03 Zero-Trust Infrastructure, 04 zkML Assurance, 05 PQC WORM Ledger, 06 OSCAL Crosswalk, 07 Supervisory Digital Twin, 08 Transcript & Intervention Registry, 09 Early Warning & Alerts, 10 Ω-GAR Long-Horizon. The dashboard fixture added in this window, `webapp/src/data/dossier-2027-001.ts` (PR #447, commit `e3be9d2`), names them: 01 Constitutional Attestation, 02 Containment Envelope, 03 Compute Governance, 04 Evidence & Sealing, 05 Identity & Keys, 06 Model Provenance, 07 Data & Retrieval Integrity, 08 Cross-Border Custody, 09 Market Conduct & Fairness, 10 Long-Horizon Stewardship. Both sets are labelled 01–10, both carry GREEN statuses, and neither file references the other. A supervisor drilling from a dashboard tile into the sealed dossier would land on a different domain. This is a data-governance defect, not a cosmetic one, and it was introduced by an in-window change.

## 6.3 Real control-status evidence on `5ad7882`

| Artifact | Observation | Evidence class |
|---|---|---|
| `governance_artifacts/control_library.yaml` | Control library source used by generators | `DESIGN_ONLY` |
| `governance_artifacts/sentinel_governance_index_v6.yaml` | Sentinel Governance Index v6.0, as of 2026-06-27; 24 artifacts SGI-01 to SGI-24; GIES modules GIMM/GIAF/GEE/META; tiers A runnable and verified, B design-level, C declarative, D prose. SGI-01 KillSwitchAbstract tier A, SGI-02 AdmissionWithAttestation tier A, SGI-03 SentinelContainmentProtocol tier A, SGI-04 SIP v3 tier B and not TLC-gated, SGI-05 MultiJurisdictionOverride tier A | `DESIGN_ONLY` |
| `governance_artifacts/validate_governance_index.py`, `check_evidence_freshness.py` | Index validation and freshness checks | `LOCAL_EXECUTION` when run; not run in this collection |
| Control Effectiveness Index | 20.0% (4.0/20) recorded by R4 at 16:07Z on 2027-01-01; 40.0% (6.0/15) recorded by the independent re-performance at 16:20Z | In-window `LOCAL_EXECUTION`, not re-performed here |
| `tests/test_eu_dossier_2027_004.py` | Recomputes the independent dossier's arithmetic and label legend from `scripts/eu_dossier_risk_model.py`; passes in `pytest tests` (246 passed) | `LOCAL_EXECUTION` |
| Control status rule | A local passing test never sets the full hybrid/WORM `cry-02` control to `SATISFIED` | `DESIGN_ONLY` rule, honoured in the 2027-01-01 daily |

## 6.4 OSCAL assessment

- **Current state:** repository OSCAL artifacts carry `"oscal-version": "1.1.2"`. **OSCAL 1.2.3 is a qualified compatibility target and open gap**, not current repository state. The fixture's own certificate line says "OSCAL 1.1.2", so the estate's simulated display and its real state agree only on the version number, not on the "stable across 16+ regimes" claim.
- **Artifacts present:** `catalog_sentinel_v24_env_rte.json`, `catalog_sentinel_v24_excerpt.json`, `sentinel_control_catalog_v1.yaml`, `annex_iv_section_map.yaml`, `dora_framework_map.yaml`, `nist_ai_rmf_map.yaml`, `oscal_conformance.py`, `generate_annex_iv_dossier.py`, `generate_dora_ict_register.py`, `generate_nist_rmf_crosswalk.py`, and a `generated/` directory.
- **SSP and assessment-results:** the `governance_artifacts/` directory contains no `system-security-plan` or `assessment-results` instance. However, the repository does contain two historical OSCAL 1.1.2 `assessment-results.json` drafts under `docs/reports/artifacts/gien_2026_09_06/` and `gien_2026_09_14/`. Both identify themselves as `DRAFT-PENDING-ASSESSMENT-PLAN`; their `import-ap` UUID references are unresolved. The 2026-09-14 package's `validation_results.json` reports schema checks but explicitly records `assessment_plan_import: UNRESOLVED-NOT-VALIDATED`, `production_and_legal_conformity: NOT-ASSESSED`, and `ssp_schema_validation: NOT-RUN-MISSING-INSTANCE`. `NAVIGATING_AI_SAFETY_GLOBAL_GOVERNANCE_SENTINEL_V24.md` contains OSCAL 1.2.3 SSP and assessment-results examples, but these are embedded design examples, not a separately validated filing package. Correct status: historical assessment-results drafts exist; a current approved assessment plan and validated SSP/assessment-results package do not. The acceptance gate in section 7.4(8) cannot yet be exercised against the current reporting window.
- **Δ_OSCAL:** NOT COMPUTED (section 5.4). The `oscal-diff` CI job is SKIPPED.
- **Conformance check:** `oscal_conformance.py` exists; a passing local conformance check is not an EU conformity assessment.
- **Crosswalk:** `compliance/crosswalk.yaml` at rev 1165 with 18 regimes (R4-recorded, reconfirmed by the independent collection); `scripts/crosswalk_snapshot.mjs` imports an undeclared `yaml` package (R4-recorded; the gate installs an unpinned `yaml@2` at runtime, and a clean checkout raises `ERR_MODULE_NOT_FOUND`). The fixture lists "16+ regimes" and mixes real instruments (EU AI Act, NIST AI RMF 1.0/AI 600-1, ISO/IEC 42001, Basel III/IV, SR 11-7, SR 26-2, DORA, NIS2, GDPR, MAS/HKMA FEAT, FCA SMCR & Consumer Duty, HKMA Fintech 2030 AI², SEC Rule 17a-4, FCRA/ECOA, ICGC/GASO) with two fictional ones ("Interstellar AI Governance Accord", "Galactic Treaty Framework") without a fiction label.

## 6.5 OPA/Rego assessment

Policy modules present under `governance_artifacts/rego/`: `release_gate.rego` with test, `high_impact_credit.rego` with test, `fairness_credit_decision.rego`, `attestation_gate.rego` with test, and `POLICY_REVIEW.md`. Additional OPA material sits under `governance_blueprint/opa/`. In-window, PR #453 added `policies/trust_backbone.rego` (70 lines, default deny, Rego v1) whose header states it was structurally checked only because no OPA binary exists in the build environment. These are policy-as-code and testable repository objects. They are not evidence that an institution's live admission, release, emergency-stop or regulator-export path enforced those policies in the window. No OPA binary was executed in this collection, no policy bundle digest or decision-log digest exists, and no CI context named OPA appears in the rollups of `61c7cf7` or `5ad7882`. The next gate should record bundle digest, decision-log digest, input evidence, evaluator version, signer and fail-closed behaviour.

# 7. Post-quantum WORM and Merkle-DAG audit-ledger integrity

## 7.1 Current boundary

- `pqc_worm_logger.py`: local JSON artifact with SHA-384 canonical batch digest and a demo HMAC-SHA-512 placeholder; no Kafka, S3 Object Lock, production PQC signature, Merkle tree, HSM/KMS custody, trusted timestamp or hardware attestation. Issue #454, opened in-window at 20:15:37Z, records that a same-named logger in the companion repository `OneFineStarstuff/Omni-Sentinel-App` reports S3 Object Lock COMPLIANCE success without credentials or network; that claim is not reproducible in this repository either.
- `governance_artifacts/kafka/pqc_worm_logger_v2.py`: in-memory ML-DSA-65 software test harness built on the pure-Python `dilithium-py` library. Its docstring states the limits: no Kafka, S3 or object-lock connection; retention metadata is descriptive only, included in the signed payload so that local tampering is detectable; no persistent identity, HSM/KMS custody, FIPS 140 module validation, hybrid Ed25519 + ML-DSA signatures, SLH-DSA root anchoring, ML-KEM transport, trusted timestamps or WORM enforcement. `ALG = "ML-DSA-65"` with an explicit note that library or module validation is not asserted; `RETENTION_YEARS = 7`.
- **Executed in this window:** `python3 -m pytest governance_artifacts -q` → 11 passed in 1.51 s, of which 7 are the ML-DSA-65 harness tests (`test_alg_is_ml_dsa_65`, `test_chain_verifies_clean_in_memory_only`, `test_retention_metadata_is_descriptive_not_cloud_enforced`, `test_retention_metadata_tampering_is_detected`, `test_tamper_entry_detected`, `test_chain_reorder_detected`, `test_signature_forgery_detected`). The `runnable-assurance` CI context passed on `61ff01d` at 19:16:49Z and is green on `61c7cf7` and `5ad7882`.
- **In-window Merkle artifact (design only):** PR #453 adds `scripts/evidence_bundle.py` (144 lines), a deterministic Merkle sealer with domain-separated SHA-256 leaves (`sha256(0x00 || sha256(file_bytes))`) and nodes (`sha256(0x01 || left || right)`), sorted paths, odd-level self-pairing and single-leaf identity, plus `schemas/evidence-envelope.schema.json` and `tests/test_trust_backbone_contracts.py`. It is unmerged and uses SHA-256, not SHA-384 as the fixture claims; it is a bundling utility, not a WORM ledger.
- **The simulated fixture's signature blocks have no code behind them.** GIEN-DOSSIER-2027-002 displays `ML-DSA-87: 0xa3a15d50af429ce307acf20a4046f60de5aa01965d4dbb1b2f9a8c25d428fb1c`, `Falcon-1024: 0x0f49d860211cdec7e1ec3fe6b93062462e72f05fbb3861a8e6fa2dba2832dcfd`, `SLH-DSA: 0x6cf06380a3f610abbc2c6cd2211ade7e784ae01719320825ae6bdf4f8d4cbcde`, "26 artefacts sealed; SHA-384 digests; zero ledger gaps", with Merkle root `0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a` chained to `0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953`. These are [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]. No ML-DSA-87, Falcon-1024 or SLH-DSA implementation exists; the webapp fixture `dossier-2027-001.ts` (added in-window) likewise carries a hardcoded 64-hex `ML-DSA-87 (FIPS 204)` value, which the R4 collection had flagged as a pattern to remove.

## 7.2 FIPS 203/204/205 mapping

| Primitive | Role | Repository status | Evidence class |
|---|---|---|---|
| ML-KEM (FIPS 203) | Key encapsulation and key establishment | **Not implemented.** No ML-KEM implementation or dependency on `5ad7882`: no `kyber_py`, `liboqs`, `oqs` or `ML_KEM_` import in any runtime module and no such package in any dependency manifest. The string `pqcrypto` occurs only in `rag-agentic-dashboard` generator scripts and their JSON/HTML outputs as illustrative Dilithium3 snippets, and `Kyber` only in design documents, blueprints and simulated fixtures. | `UNAVAILABLE` |
| ML-DSA (FIPS 204) | Digital signatures | **Local harness only:** ML-DSA-65 through `dilithium-py`, in-memory, 7 tests passing. No ML-DSA-87 implementation; the `mldsa87_` label sites in the companion repository are labels, not implementations. | `LOCAL_EXECUTION` (harness), `DESIGN_ONLY` |
| SLH-DSA (FIPS 205) | Stateless hash-based signatures, root anchoring | **Not implemented.** No `slhdsa` module or reference. The fixture's "SLH-DSA" signature block and the 2027-01-01 fixture's "SLH-DSA backstop" and "Falcon-1024" have no code. | `UNAVAILABLE` |
| Hybrid Ed25519 + ML-DSA | Transitional dual signature | Named as out of scope in the harness docstring. Under the NIST schedule of 2026-12-30, Ed25519 is deprecated now and standalone use is disallowed after 2027-12-31 except legacy verification. NIST permits a disallowed-generation algorithm to remain one component of a dual signature when the other component is approved (ML-DSA), so the hybrid is allowed; excluding Ed25519 from new designs is a conservative choice here, not a NIST prohibition. | `DESIGN_ONLY` |
| Merkle-DAG ledger | Tamper-evident audit chain | **No ledger implementation.** `api/src/server.ts:36` holds a hardcoded fixture literal `merkleRoot: '0xa3f6c81d…'`; `artifacts/templates/governance-verify-cli.py` mentions Merkle and Ed25519 as a template; PR #453 adds a SHA-256 evidence sealer (unmerged). | `UNAVAILABLE` / `SIMULATION_ONLY` |
| WORM storage | Object Lock, Kafka delivery, legal hold, readback | **Not implemented.** No Kafka client, no S3 Object Lock configuration, no readback receipt, no HSM/KMS custody. | `UNAVAILABLE` |

## 7.3 Design implications of the NIST acceleration

The 2026-12-30 schedule shortens the runway and changes the target architecture. The estate's design notes still describe a hybrid Ed25519 + ML-DSA envelope and an SLH-DSA root anchor as future work, and its simulated fixture names ML-DSA-87, Falcon-1024 and SLH-DSA as if implemented. Three corrections follow: the hybrid signature profile should be re-specified without Ed25519 as a long-lived component (a conservative choice; NIST's dual-signature exception would still allow Ed25519 + ML-DSA), for example ML-DSA primary with SLH-DSA backstop or a different approved pairing; ML-KEM must be added for envelope transport and key establishment because finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are already disallowed; and a cryptographic bill of materials with key, certificate and protocol inventory is now the precondition for any credible migration schedule, because the EU roadmap's end-2026 start-of-transition date, which is policy guidance for Member States, passed on 2026-12-31 without one. The evidence sealer in PR #453 should also be re-specified to a hash the estate intends to rely on (SHA-384 or SHA-512) if the fixture's "SHA-384 digests" claim is to mean anything.

## 7.4 Required acceptance gates

1. Prove the exact signature envelope and algorithm roles with cross-language test vectors, and show that no deprecated curve or algorithm is required for new signatures after 2027-12-31.
2. Demonstrate HSM/KMS key generation, identity binding, rotation, revocation, access policy and four-eyes approval.
3. Demonstrate Kafka delivery, S3 Object Lock compliance mode, versioning, retention, legal hold, deny-delete, read-after-write and provider receipt, and withdraw the companion-repository "COMPLIANCE" claim until it is met (issue #454).
4. Demonstrate deterministic Merkle construction, inclusion proofs, root signing, external anchoring and independent verification.
5. Demonstrate trusted time and clock-failure behaviour.
6. Demonstrate downgrade and rollback resistance, including resistance to an attacker forcing the verifier onto a deprecated algorithm.
7. Have an independent reviewer reproduce verification from a clean environment.
8. Map each result to a current OSCAL assessment-results instance without upgrading design-only or local-only evidence to production status; first resolve the historical draft lineage, supply and approve the assessment plan, create or update the current SSP, and validate the assessment-results references (section 6.4).

# 8. Control-plane assurance assessments

This section covers the remaining focus areas in one place: RSI, StaR-MoE routing, the zk proof pipeline, RTEE/TEE/TPM attestation, Kubernetes/GitOps posture, Autonomous Supervisory Agent drift and Supervisory Digital Twin Panels, CFE-1.0/SGR-028/TLA+, the Transcript Registry and Intervention Proof Verifier, zk voting, treaty audit readiness, and long-horizon architecture. Each subsection states the simulated display for this window first, then the real evidence, then the coherence finding.

## 8.1 RSI assurance

The [FICTIONAL] RSI package remains draft and plan-only:

| Layer | Current status |
|---|---|
| Claim classes | A1 self-attestation, A2 automated test evidence, A3 independent assurance are specified. |
| Readiness | E0–E4 levels are specified; no evidence supports a production readiness upgrade. |
| Lifecycle rules | R1–R7 and R9 are implemented by `scripts/rsi_claim_lifecycle.py`; R8 refresh ownership and R10 revocation at source remain process controls. The script, its example claim register `docs/rsi/examples/claim_register.json` and its tests `tests/test_rsi_claim_lifecycle.py` were added in-window by PR #445 (`af5dca1`). |
| Evidence | Taxonomy, schemas, registry (`scripts/rsi_evidence_registry.py`), experiment plan (`scripts/rsi_experiment_plan.py`), validator (`scripts/validate_rsi_package.py`, modified in-window by PR #445), `GIEN_RSI_Assurance_Specification_2026-12-29.md` v0.2 DRAFT (modified in-window), and threat model exist; no executed pilot or citable production claim was verified. |
| Release boundary | No autonomous change to execution boundary, security policy, evidence validator, key management, release gate or approval authority; no self-approval. |

Required next evidence is a preregistered experiment, matched budgets, baseline, hypotheses, stopping rules, signed run manifest, independent replication, negative-result recording, containment and rollback evidence, and a named independent reviewer. None exists. The in-window addition of an executable claim-lifecycle gate is the first real code in this area and is a genuine improvement; it still operates on fixture claims.

## 8.2 StaR-MoE routing and Mixture-of-Experts stability

Simulated display: the 2027-01-02 fixture contains no MoE-specific routing figures; StaR-MoE appears only in prose. Any routing-entropy, load-ratio or drop-rate value would therefore be an invention and is not shown.

Real code: `governance_artifacts/routing/sara_acr_router.py` with `test_sara_acr_router.py` implements the [FICTIONAL] SARA (Stabilized Adaptive Routing Algorithm) and ACR (Adaptive Capacity Regulation) router for MoE routing stability, backing OSCAL control `rte-01`. Invariants: I1 normalised routing entropy ≥ `ENTROPY_MIN` 0.80; I2 max/mean expert load ratio ≤ `LOAD_RATIO_MAX` 1.60; I3 dropped-token fraction ≤ `DROP_MAX` 0.02. It is deterministic, seeded and standard-library only. Executed in this window: 4 tests passed as part of the 11 `governance_artifacts` tests (`test_baseline_router_collapses`, `test_stabilized_router_satisfies_invariants`, `test_stability_holds_across_seeds`, `test_acr_capacity_bounds_max_load`). Coherence finding: this is a seeded simulation that shows the stabiliser satisfies its invariants on synthetic traffic; there is no production MoE inference service, no real expert-load telemetry, and no "StaR-MoE" implementation under that name. No routing code changed in this window.

## 8.3 zk-verified AI controls and proof-pipeline health

Simulated display: zkML pipeline health 99.5% held, p99 proving latency 3.4 s held, discrimination index 0.955 (80th compliant window, floor 0.800), zk-STARK Stage C build day 66 on plan, SnarkPack batching nominal [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real code under `governance_artifacts/zk/`: Circom circuits `src1_concentration_bound.circom`, `src_fair1_reason_code_check.circom`, `gsm_transition/GSM_Transition_Circuit.circom`; Groth16 build artifacts (`pot12` Powers-of-Tau file, `src1_final.zkey`, `verification_key.json`, `proof.json`, `witness_compliant.wtns`); `build/SRC1Verifier.sol`; `gcir_harness.py`; `proof_statement_schema.json`; `run_src1_proof.sh`; `run_relayer_pipeline.sh`. `governance_blueprint/SystemicRiskAggregator.circom` adds a blueprint circuit. No circom compiler or SNARK prover was run in this collection, so the artifacts are `DESIGN_ONLY` build outputs of unknown freshness. No STARK, no SnarkPack, no recursion or folding implementation, no trusted-setup ceremony transcript, no deployed verifier address and no on-chain verification log were found. Proof liveness, fairness and performance cannot be measured without a prover service; they are `UNAVAILABLE`. The only in-window change touching this area is a verification-only test (`tests/test_eu_dossier_2027_004.py`) and a lockfile for `gien-platform`, not the proof pipeline.

## 8.4 RTEE, TEE, TPM and vTPM attestation coherence

Simulated display: TEE/TPM/vTPM coherence across 52 RTEE nodes at 52/52 and 99.7%, zero transients, vkFM key rotation nominal, gVisor performance within envelope [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: one attestation stub exists at the repository root, `tee_tpm_attestation.go` (added 2026-12-09 in `c90d525`). It is `package main`, defines `type AttestationProvider struct { PCRValues map[int][]byte }` and `func (ap *AttestationProvider) VerifyPCRMatch(expected map[int][]byte) bool`, which loops over the expected map and compares byte slices against the in-memory `PCRValues` map. It imports `crypto/sha256` without using it, so `go build` fails with "imported and not used: crypto/sha256"; it was not compiled or executed in this collection. It reads no TPM quote, no vTPM endorsement, no event log and no signature from a golden baseline: the comparison is against caller-supplied in-memory bytes, so it is a naming and control-flow stub, not a remote-attestation verifier. A search for `vTPM`, `TPM2`, `RTEE` returns only dashboard fixture and page files under `gien-supervisory-brief/src/` and `gien-platform/src/pages/ZeroTrustAttestation.tsx` and `GovernancePolicySimulator.tsx`, plus the comment in the stub. Design-level artifacts that touch attestation are `governance_artifacts/tla/AdmissionWithAttestation.tla` (SGI-02, tier A) and `governance_artifacts/rego/attestation_gate.rego` with its test; PR #453's trust-backbone policy adds a `provenance.verified` input, again design-only. No TPM quote, no vTPM endorsement, no measured boot log, no remote-attestation verifier, no key rotation record. Coherence finding: the console renders 52 attested nodes from fixture data while the evidence boundary contains zero quotes; the only honest label for the attestation claim is `UNAVAILABLE`.

## 8.5 Kubernetes, GitOps and zero-trust deployment posture

Simulated display: GitOps 219/219 reconciled, signed commits, policy gates green, zero drift outside OPA envelope [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]. The "signed commits" line is contradicted by section 4.1: nine of fourteen in-window commits are unsigned. The "zero drift outside OPA envelope" line is unverified: no OPA evaluation or decision log exists in the window and the `oscal-diff` job is skipped.

Real evidence: no `kind: Deployment`, `StatefulSet`, `DaemonSet`, Argo CD `Application` or `Kustomization` manifest exists in the repository. The only Kubernetes-shaped YAML files are `docs/reports/blueprint_artifacts/T9_K8s_NetworkPolicy_Example.yaml` and `docs/reports/artifacts/gien_2026_09_14/network_policy_example.yaml`, both examples. `governance_blueprint/terraform/` holds infrastructure definitions of unspecified scope. There is no cluster, no GitOps controller, no admission controller, no signed-image policy and no runtime drift telemetry in the evidence boundary. Zero-trust posture is `UNAVAILABLE`. In-window supply-chain changes are real but narrow: `9937c02` changed `.github/workflows/gien-platform-ci.yml` from range-based installs to `npm ci` against a committed `gien-platform/package-lock.json` (`c4d6f13`), with pinned action SHAs, a provenance contract test, a build and a dev-server smoke test; PR #453 proposes `rulesets/main.ruleset.json` and `policies/trust_backbone.rego` as config-as-code. To make the posture assessable the estate would need committed manifests with default-deny NetworkPolicies, least-privilege RBAC and service accounts, Pod Security Standards, an admission policy layer (OPA Gatekeeper or Kyverno) wired to the existing Rego modules, Sigstore/cosign signing and verification, and SLSA provenance.

## 8.6 Autonomous Supervisory Agent drift and Supervisory Digital Twin Panels

Simulated display: ASA drift +0.01σ, contained; kill-switch heartbeats 5/5, median 1.6 s; Panels 13–15: 1,597 checks, 100% bit-identical replay under `REPLAY-RB-2027-002`, 38th window under the confirmed 3 m 08 s / 3 m 07 s reference mark; `Δ_drift` 0.0σ, 65th window inside ±0.1σ; no DRILL (Saturday cadence), DRILL-055 week CLOSED, compute governance BASELINE the entire window, 37th consecutive drill-free window, zero ELEVATED excursions [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: no ASA runtime, no panel harness, no replay log with that identifier. Related repository tooling is `scripts/determinism_scan.sh`, `scripts/reproducible-build.sh` and the `gien-trust-gates` CI contexts (`determinism`, `reproducible-build`), all SUCCESS on `61c7cf7` and `5ad7882`. Live `Δ_drift` is NOT COMPUTED. Coherence finding: the only real determinism evidence is build-level reproducibility in CI; it does not substitute for a panel replay, and the check count rose from 1,594 to 1,597 with no harness change in the repository.

## 8.7 CFE-1.0, Protocol SGR-028 and TLA+ formal assurance

Simulated display: TLA+ rev 1224, 94/94 invariants passing; SGR-031 closed at 99.6% college approval (dossier-001); SGR-032 scoping opened; college votes HELD this window; weekly aggregation records TLA+ +6 invariants (rev 1218→1224) and college-vote windows 362–365 and 001 at 5/5 [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: [FICTIONAL] CFE-1.0 and Protocol SGR-028 are constitutional research constructs. TLA+ specifications exist under `governance_artifacts/tla/`: `KillSwitchAbstract`, `AdmissionWithAttestation`, `MultiJurisdictionOverride`, `SentinelContainmentProtocol`, `containment_invariants`, `sip_v3/SIPv3_Federated_Protocol.tla`; also `SIP_v3_Formal_Specification.tla`, `artifacts/tla/OmniSentinelContainment.tla` and `governance_blueprint/SentinelContainmentProtocol.tla`. The Sentinel Governance Index v6.0 grades SGI-01, SGI-02, SGI-03 and SGI-05 tier A (runnable and verified) and SGI-04 SIP v3 tier B, explicitly not TLC-gated. No TLC model-check run was executed in this collection and no TLC output log is attached; the tier A label is a repository self-assessment. "Invariant proofs" is a loose description: these are model-checked specifications, and no TLAPS machine-checked proof exists. The blueprint also carries `OmegaActualTreatyEngine.sol` and `contracts/OmegaActualTreatyEngineHardened.sol`, fictional treaty-engine contracts with no deployment evidence.

## 8.8 Transcript Registry, Intervention Proof Verifier, continuous assurance lifecycle, zk voting and treaty audit readiness

Simulated display: Transcript Registry 499 entries held; Intervention Proof Verifier 0 open, 4,641 cumulative; continuous assurance traces complete; zero-knowledge voting HELD with N-103 closed at 99.6% and N-104 open; college votes HELD [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: no Transcript Registry, Intervention Proof Verifier contract, continuous assurance trace store or zk-voting protocol exists in code. The terms appear only in prose and dashboard fixture data. Treaty audit readiness: **NOT READY**; the fictional treaty framework has no executed instrument, no audit log and no counterparty. The only real continuous-assurance mechanisms in the repository are the CI gates listed in section 4.3, the validators run in section 4.7 and the new claim-lifecycle script in section 8.1.

## 8.9 Long-horizon architecture, 2026–2035 and 2035–2100+

The repository carries `governance_blueprint/roadmap_2026_2035.yaml`, `governance_blueprint/civilizational_compute_governance_framework.yaml`, `governance_blueprint/GIES_FORMAL_SPECIFICATION.md` and `docs/reports/GIEN_UNIFIED_SUITE_INDEX_2026_2035.md` (the index was added in-window by `d694dce`, and the suite index was modified again by `c3b888f`). All are [FICTIONAL] research architecture. Recommendations: keep every long-horizon construct segregated from legal obligations and supervisory findings; maintain a horizon-scanning register that records which real instrument (NIST schedule, EU roadmap, AI Act amendment, CRA) each phase claim depends on; and record explicitly that no extrapolation from this repository supports a 2035–2100+ forecast. For 2026–2035, the only real, dated obligations are the EU and NIST timelines in sections 3 and 11.3. The fixture's Ω-GAR readings (CESI 0.592, UCSI 0.762, UCI 0.788, CDS 0.072, Infinity Pillar 99% held) are placeholders with no model, input or computation behind them.

# 9. EU and multi-jurisdictional applicability matrix

Legal references below are EUR-Lex ELI addresses only; no secondary summaries are used as legal sources. Reachability was checked on 2027-01-02 (NIST HTTP 200; EUR-Lex HTTP 202 edge challenge) and article-level content is carried from the 2027-01-01 collection.

| Framework | Verified state for this window | Immediate repository question | Required next action |
|---|---|---|---|
| EU AI Act, Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744 | General application from 2 August 2026; prohibitions from 2 February 2025; GPAI obligations from 2 August 2025; Annex III high-risk Chapter III Section 1–3 obligations from **2 December 2027**; Annex I from **2 August 2028**; Articles 102–110 from 27 July 2026; new Article 5 prohibitions and Article 50(2) legacy marking transition from **2 December 2026**. | Is the actual deployed product an AI system; what are provider and deployer roles, intended purpose and classification? | Produce a legal applicability memo and system inventory against the amended dates before claiming Annex IV relevance. Re-baseline WP-137 and WP-153 Edition 2. |
| DORA, Regulation (EU) 2022/2554 | Applies since 17 January 2025 (Article 64); Article 28(3) register of information on ICT third-party arrangements; register RTS in Delegated Regulation (EU) 2024/2956, applicable from 17 April 2025. | Is a covered financial entity relying on this system or on an ICT third party? | Build an entity-specific ICT register, risk ownership, resilience testing, incident and third-party evidence. |
| NIS2, Directive (EU) 2022/2555 | Measures transposed and applied from 18 October 2024 (R4-recorded); technical requirements in Implementing Regulation (EU) 2024/2690. | Is the operator an in-scope essential or important entity in a covered sector under national transposition? | Confirm entity and jurisdiction with counsel or competent authority; map management, vulnerability handling and incident controls. |
| GDPR, Regulation (EU) 2016/679 | In force. | Does the system process personal data or support solely automated decisions? | Complete data-flow, lawful-basis, minimisation, DPIA screening, access, retention and Article 22 analysis where relevant. |
| Cyber Resilience Act, Regulation (EU) 2024/2847 | Reporting obligations on actively exploited vulnerabilities and severe incidents live since **11 September 2026** (113 days at window close); full application from 11 December 2027; Article 14(2) 24 h early warning, 72 h vulnerability or incident notification, then a final report: within 14 days after a corrective or mitigating measure is available for an actively exploited vulnerability, and within one month after the 72 h notification for a severe incident. | Is a product with digital elements placed on the EU market, and is the estate a manufacturer with Article 14 duties? | Publish a CRA Article 14 procedure and run a drill; determine product scope and manufacturer role. With 425 reported open vulnerabilities and no triage, the absence of a procedure is the single most time-sensitive gap in this matrix. |
| Cybersecurity Act, Regulation (EU) 2019/881 | In force; ENISA mandate and certification framework. | Is a relevant certification scheme or assurance level in scope? | Identify product or service category and applicable scheme; do not treat OSCAL as certification. |
| eIDAS 2, Regulation (EU) 2024/1183 | In force (R4-recorded). | Are trust services, wallets or qualified signatures relied on? | Map only if identity or trust-service functions are in scope. |
| EU PQC roadmap | Commission Recommendation of 11 April 2024 and NIS Cooperation Group roadmap of 23 June 2025; Member States to start transition by end 2026 and complete high-risk use cases by end 2030. | Which long-lived or high-risk assets need inventory and migration first? | Inventory algorithms, certificates, protocols, retention horizons and crypto dependencies; define milestones. The end-2026 start milestone was missed. |
| NIST transition schedule (technical, not EU law) | Deprecated now: ECC below 384 bits including P-256 and Ed25519; disallowed now: finite-field DH and MQV with FIPS 186-type parameters; disallowed after 2027-12-31: those ECC curves, legacy verification excepted; deprecated after 2028-12-31: RSA, P-384 and larger; disallowed after 2032-12-31: quantum-vulnerable algorithms. Supersedes IR 8547 and SP 800-131A. | Which repository dependencies, signatures and keys rely on deprecated or soon-disallowed algorithms? | Produce a CBOM; replace the IR 8547 citations in the eight governance documents that still present it as current (section 3.1); re-specify the hybrid profile; correct the simulated fixture's FIPS claims. |

## 9.1 Stale planning dates in the repository

`GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md` (WP-137, dated 2026-12-03) still maps its gates and rollout to the original AI Act dates: its Section 2 table marks 2026-08-02 as "LIVE — 4 months in force" for Annex III obligations and 2027-08-02 as "8 months out" for Annex I, with further 2027-08-02 references in its roadmap and risk register (lines 22, 35, 36, 76, 145, 159). Regulation (EU) 2026/1744 moved those dates to 2027-12-02 and 2028-08-02. The plan's dates are wrong in both directions: it treats an obligation as already live that is not due until December 2027, and it targets August 2027 for one that is due in August 2028. The plan also predates the NIST acceleration of 2026-12-30. The governing addendum `GIEN_BACKBONE_PLAN_EDITION2.md` (WP-153, Edition 2.0, 2026-12-06, "NORMATIVE PLAN ADDENDUM") states that Edition 2 governs where the two differ, and it still lists 2 August 2027 as the Article 6(1) high-risk product date (line 51). Neither document was corrected in this window; both are P0 items in section 11.

# 10. Application quality, dashboard and UX probing questions

## 10.1 Quality signals observed in the window

| Signal | Observation | Evidence class |
|---|---|---|
| Vercel Production | 10 of 10 deployments FAILURE (09:33:45Z `f422a66` to 19:15:18Z `61ff01d`); 2 more FAILURE post-window; root cause unavailable | `LOCAL_EXECUTION` (status read) / cause `UNAVAILABLE` |
| Vercel Preview | 67 of 67 SUCCESS (09:29:54Z on 2027-01-01 to 05:35:56Z on 2027-01-02) | `LOCAL_EXECUTION` |
| GitHub Pages | 10 deployments in window, each superseded; last in-window on `61c7cf7` at 20:55:56Z; post-window `5ad7882` ACTIVE at 09:49:39Z–09:50:06Z | `LOCAL_EXECUTION` |
| Debricked "Vulnerability analysis" | ACTION_REQUIRED on `61ff01d`, `61c7cf7` and `5ad7882`; repository-wide broken installation, pre-existing | `LOCAL_EXECUTION` |
| `oscal-diff` | SKIPPED on the main-branch commits evaluated (the job is conditioned on `pull_request` events); pull-request runs not collected | `LOCAL_EXECUTION` |
| Ruleset enforcement | No required checks, zero required approvals, bypass exercised nine times by unsigned direct pushes; PR #453 proposes a fix, unmerged | `LOCAL_EXECUTION` |
| Open vulnerabilities | 425 on the default branch (22 critical, 187 high, 183 moderate, 33 low) reported by GitHub on the 20:05Z push; no triage, no alert-endpoint read permission | `LOCAL_EXECUTION` (GitHub message) |
| CI runs (independent in-window collection, window ending 16:21Z on 2027-01-01) | 681 completed runs: 500 success (73.4%), 90 action_required, 50 failure, 8 cancelled, 33 startup_failure; Pull Request Labeler last 30 runs all `startup_failure` | In-window `LOCAL_EXECUTION`, not re-performed |
| Local test suites | Base `5ad7882`, before this report existed: validator 15 reports passed; unittest 22 OK; `pytest governance_artifacts` 11 passed; `pytest tests` 246 passed. Tree of this pull request: validator 16 reports passed with this dossier registered; unittest 22 OK; `pytest governance_artifacts` unchanged at 11 passed; `pytest tests` 249 passed with the three new contract tests | `LOCAL_EXECUTION` |
| Build integrity (R4-recorded, not re-run) | `gien-supervisory-brief` `npm run build` failed on two TypeScript errors in `src/data/scenarioData.ts` (lines 497 and 702); deployed page ships raw `/src/main.tsx` and renders blank; site root title "RAG System — Executive Governance & Status Report"; `sitemap.xml` 404 | Prior-window `LOCAL_EXECUTION` |
| Domain taxonomy conflict | `webapp/src/data/dossier-2027-001.ts` (added in-window, PR #447) names domains 01–10 differently from the sealed dossier text (section 6.2) | `LOCAL_EXECUTION` |
| Fixture-versus-reality contradictions | GIEN-DOSSIER-2027-002 claims FIPS 203/204/205, ML-DSA-87, Falcon-1024, SLH-DSA, 26 sealed artefacts, 100% ZTAI-02 closure, signed commits and zero drift outside OPA envelope; none is supported by code, and nine of fourteen in-window commits are unsigned | `LOCAL_EXECUTION` |
| Hardcoded signature literal in new fixture | `webapp/src/data/dossier-2027-001.ts:15` carries a hardcoded 64-hex `ML-DSA-87 (FIPS 204)` value, the pattern R4 asked to remove | `LOCAL_EXECUTION` |
| Open pull requests | 85 open (20 draft) of 435 ever; oldest #166 from 2026-10-16; #448, #453 and the older competing PQC envelope proposals #431 and #435 unreconciled | `LOCAL_EXECUTION` |

## 10.2 Probing questions

1. What is the canonical frontend and deployment path, and which environment is authoritative when repository, GitHub Pages, Vercel Preview and Vercel Production disagree? Production failed on all 10 attempts in the window while Preview succeeded on all 67 — what differs in build command, output directory, root directory and environment?
2. Why is the Vercel Production build log not accessible to the assurance session, and who will attach it to the next dossier (issue #455)?
3. The simulated certificate says "evidence quote age 12 h at seal". What is an evidence quote, where is it produced, and what happens to the dashboard when no quote exists (as is the case)?
4. Can a regulator export the exact source revision, UTC window, schema version, freshness, manifest, signer and verification result for every displayed value?
5. Which of the two domain taxonomies for 01–10 is canonical, who owns the mapping, and will the dashboard tile labels be reconciled with the sealed dossier before the next close?
6. Are `[FICTIONAL]`, `SIMULATION_ONLY`, `LOCAL_EXECUTION`, `DESIGN_ONLY`, `UNAVAILABLE` and `NOT_CONNECTED` visually and semantically distinct at every drill-down level, including the two fictional regimes listed beside real ones in the crosswalk display?
7. Can users mistake `p(doom)`, `S_sys` or `G-SRI` placeholders for probabilities, forecasts, thresholds, capital metrics or legal findings — especially when three simulated series use the same names on different scales in one dossier?
8. Does the PQC UX show key identity, algorithm role, rotation, revocation, downgrade status and verifier result rather than only a green signature icon, and does it warn that Ed25519 is deprecated as of 2026-12-30 and that no ML-KEM, ML-DSA-87, Falcon or SLH-DSA code exists?
9. What happens when S3 Object Lock, Kafka, trusted time, external anchoring, HSM/KMS or TEE attestation is unavailable — does the console display `UNAVAILABLE` or fall back to fixture values such as "S3 Object Lock COMPLIANCE" (issue #454)?
10. Why does the console display 52 attested RTEE nodes and "TEE 52/52 at 99.7%" when the only attestation code is a non-compiling Go stub that compares in-memory maps?
11. How will the 425 open vulnerabilities (22 critical) be triaged, who owns the burn-down, and what is the remediation SLA aligned to the CRA Article 14 reporting clocks (24 h early warning, 72 h notification, then a final report 14 days after a corrective or mitigating measure is available for an actively exploited vulnerability, or one month after the 72 h notification for a severe incident)?
12. Why does PR #453 propose a `trust-backbone` required check that does not exist in any workflow on `main`, and what will produce that status if the ruleset is applied?
13. Can the OSCAL diff tool reproduce a semantic `Δ_OSCAL` from two immutable snapshots, what does it report on pull requests, and will it be made to run on pushes instead of being skipped there by its `pull_request`-only condition?
14. Are exports reproducible across browsers and locales, accessible to regulators, and understandable to executives without concealing engineering detail; and does the public site still render rather than ship a raw entry file?
15. Which technical bottleneck is highest priority: authenticated evidence ingestion, provider-log access, HSM integration, WORM readback, OSCAL snapshot discipline, vulnerability triage, or RSI experiment execution?

# 11. Prioritized remediation, CI trust backbone and knowledge backbone plan

## 11.1 Gap analysis

The WP-137 plan of 2026-12-03 identified four gaps: (A) no enforced CI trust chain — gates exist but nothing requires them; (B) no evidence envelope — test results, deployments and attestations are not signed, versioned evidence objects; (C) no obligation index — regulatory obligations are not traceable to controls and evidence; (D) no machine-checked conformance — OSCAL artifacts are not validated against a target version with reproducible diffs. This full window confirms all four and adds four: (E) the cryptographic roadmap is stale against the NIST 2026-12-30 schedule, has no inventory, and the simulated fixture names algorithms no code implements; (F) simulated displays contradict measured state, and the dashboard fixture now contradicts the sealed dossier on the domain taxonomy; (G) Production deployment is broken while Preview passes (10 of 10 failed in the window); (H) 425 open vulnerabilities on the default branch (22 critical, 187 high, 183 moderate, 33 low) with no triage evidence and no alert-read permission for the assurance session.

What changed for the better in this window: an executable RSI claim-lifecycle gate (`scripts/rsi_claim_lifecycle.py` and tests, PR #445); a reproducible install for `gien-platform` (`npm ci` against a committed lockfile and pinned action SHAs, `9937c02`/`c4d6f13`); a test that recomputes dossier arithmetic from the model script (`tests/test_eu_dossier_2027_004.py`, `9937c02`); and two draft contracts for the trust backbone (PR #448 evidence envelope; PR #453 ruleset-as-code, Rego policy, evidence sealer and tests). None of the four is enforced at merge time.

## 11.2 CI trust backbone — gates and code artifacts

| Gate | Mechanism and concrete artifact | Owner | Due | Evidence class now |
|---|---|---|---|---|
| G1 Enforce merge gate | Apply a ruleset to `refs/heads/main` with a non-empty `required_status_checks` list restricted to contexts that run on every pull request (for example `run-lint`, Python CI, CodeQL, Governance Artifact Validation, and an always-running aggregate `trust-backbone` check that a real workflow emits), `required_approving_review_count: 1`, no `always` bypass actor (or a time-limited one with expiry), and a `CODEOWNERS` file covering `.github/workflows/`, `tools/`, `governance_artifacts/`, `scripts/`. PR #453 supplies the starting artifact (`rulesets/main.ruleset.json`, `scripts/validate_ruleset.py`); it must be reviewed, the missing `trust-backbone` producer workflow added, and then applied by a repository admin through the API or UI — a merged JSON file does not change settings. Path-filtered workflows (`governance-docs-lint.yml` on `docs/**`, `runnable-assurance.yml` on `governance_artifacts/**`) and the `pull_request`-only `oscal-diff` job must not be listed as required checks until they run on every pull request or are folded into the aggregate `trust-backbone` check, because pull requests outside those paths would otherwise wait for a context that never reports. | Repository admin | 2027-01-16 | Ruleset read `LOCAL_EXECUTION`; proposed contract `DESIGN_ONLY` (PR #453 open draft, approved by bot, BLOCKED) |
| G2 Signed evidence envelope | Adopt one envelope contract from the competing proposals #431, #435, #448 (WP-223 schemas: signed evidence envelope, key lifecycle, signature profile registry) and #453 (`schemas/evidence-envelope.schema.json`, `scripts/evidence_bundle.py`); require source, revision, timestamp, freshness, schema version, signer, verification, classification; add a verifier CLI and a gate that rejects unsigned evidence; reconcile #453's SHA-256 sealer with the SHA-384 claim in the dossier. | Security engineering | 2027-01-31 | `DESIGN_ONLY` (PR #448 open, 14 files; PR #453 open draft, 6 files) |
| G3 OSCAL 1.2.3 and reproducible diff | Upgrade catalogs and crosswalk to OSCAL 1.2.3; create and validate a current SSP, resolve the assessment-plan reference, and promote/update the two historical assessment-results drafts into a current evidence-linked package; fix `scripts/crosswalk_snapshot.mjs` by declaring `yaml` in the lockfile instead of installing unpinned `yaml@2` at runtime; run `oscal-diff` on push as well as on pull requests (drop the `pull_request`-only condition), make it required only once it emits on every pull request, and commit a normalized snapshot pair so `Δ_OSCAL` is computed; remove the two fictional regimes from the "16+" list or label them. | Governance engineering | 2027-02-28 | Catalogs `LOCAL_EXECUTION` at 1.1.2; diff not computed; job SKIPPED |
| G4 Dependency, vulnerability and build integrity | Triage the 425 open vulnerabilities (22 critical) and publish a burn-down with SLAs tied to CRA Article 14 (24 h early warning, 72 h notification, then a final report 14 days after a corrective or mitigating measure is available for an actively exploited vulnerability, or one month after the 72 h notification for a severe incident); publish the CRA Article 14 procedure and run a drill; keep the `gien-platform` lockfile guard (`9937c02`, `c4d6f13`); repair the Pull Request Labeler `startup_failure` runs on `pull_request_target` (last 30 runs failing); repair the Vercel Production build path (TypeScript errors in `gien-supervisory-brief/src/data/scenarioData.ts`, output directory, environment declaration) and attach the provider log; resolve or close the Debricked broken installation. | Platform | 2027-02-28 (CRA procedure 2027-01-16) | `LOCAL_EXECUTION` (statuses, counts) |
| G5 Crypto inventory and labelling | Produce a CycloneDX CBOM per repository; replace the eight `mldsa87_` label-only signature sites in `OneFineStarstuff/Omni-Sentinel-App` and the S3 Object Lock COMPLIANCE claim (issue #454); collapse the duplicate `pqc_worm_logger.py` and rename simulations so they cannot be read as production; remove the hardcoded 64-hex `ML-DSA-87 (FIPS 204)` value from `webapp/src/data/dossier-2027-001.ts`; stop the fixture from displaying FIPS 203/204/205, ML-DSA-87, Falcon-1024 and SLH-DSA as if implemented; correct the IR 8547 citations to the 2026-12-30 schedule. | Security engineering | 2027-02-28 | `DESIGN_ONLY` / `SIMULATION_ONLY` |
| G6 Post-quantum primitives | Implement ML-KEM (FIPS 203) for envelope transport; ML-DSA (FIPS 204) signatures with a validated module or HSM/KMS; SLH-DSA (FIPS 205) root anchoring; re-specify the hybrid profile without Ed25519 as a long-lived component; add key registry, rotation, revocation, trusted time and WORM readback. | Platform and security engineering | 2027-06-30 | `UNAVAILABLE` |
| G7 Knowledge backbone | Build a machine-readable obligation index: regulation → article → obligation → control → evidence → owner → due date, keyed to EUR-Lex ELI URIs with versioned snapshots; link to `compliance/crosswalk.yaml` (rev 1165, 18 regimes); add a stale-date linter that fails when a planning document cites a superseded date or standard; re-baseline WP-137 and its governing WP-153 Edition 2 (`GIEN_BACKBONE_PLAN_EDITION2.md` line 51 still lists 2 August 2027) against Regulation (EU) 2026/1744 and the NIST 2026-12-30 schedule; add a fixture-consistency check that fails when a simulated dossier names an algorithm, quote or control that does not exist in code or in the domain taxonomy. | Compliance lead | 2027-03-31 | `DESIGN_ONLY` |
| G8 Observation integrity | Grant the GitHub App security-events read permission so alert counts stop returning 403; connect the Vercel connector or add a read-only token so deployment logs and Production settings are in the evidence boundary; retire the three simulated series in favour of one versioned methodology; label fixture-driven pages in the UI; reconcile the two domain taxonomies. | Assurance lead | 2027-01-31 | `UNAVAILABLE` / `NOT_CONNECTED` |

## 11.3 Timeline mapping to EU and NIST dates

| Date | Event | Source | Estate action | Status at window close |
|---|---|---|---|---|
| 2025-01-17 | DORA applies (Regulation (EU) 2022/2554, Article 64) | Reg (EU) 2022/2554 | Confirm whether any covered financial entity or ICT third-party role is in scope; stand up the ICT register and incident process | Passed; no applicability memo, ICT register or incident procedure found |
| 2025-04-17 | DORA register-of-information RTS applies (Delegated Regulation (EU) 2024/2956) | Reg (EU) 2024/2956 | Produce the Article 28(3) register of information and evidence of the annual submission | Passed; a register generator exists (`generate_dora_ict_register.py`), no submitted register evidence |
| 2025-02-02 | AI Act prohibitions and AI literacy obligations apply | Reg (EU) 2024/1689 | Confirm no prohibited practice | Passed |
| 2025-08-02 | AI Act GPAI obligations apply | Reg (EU) 2024/1689 | Classify model role | Passed |
| 2026-08-02 | AI Act general application; AI Office enforcement | Reg (EU) 2024/1689 | Applicability memo | Passed; no memo recorded |
| 2026-09-11 | CRA reporting obligations on actively exploited vulnerabilities and severe incidents apply | Reg (EU) 2024/2847 recital 126 | Publish Article 14 procedure and drill | Passed 113 days ago; procedure not found |
| 2026-12-02 | AI Act Article 50(2) synthetic-content marking transition for systems placed before 2 Aug 2026; new Article 5(1)(ba), (bb), (1a), (1b) apply | Reg (EU) 2026/1744 | Assess whether any deployed system is in scope | Passed; no assessment recorded |
| 2026-12-30 | NIST revised transition schedule supersedes IR 8547 and SP 800-131A; from this date ECC below 384 bits including P-256 and Ed25519 are deprecated and finite-field DH/MQV are disallowed | NIST CSRC | Re-baseline crypto policy; inventory | Pre-window; not actioned |
| 2026-12-31 | EU PQC start-of-transition date (Member State policy guidance) | Commission roadmap | Inventory algorithms and high-risk assets | Passed; no inventory |
| 2027-01-16 | P0 enforce: merge gate, approvals, bypass expiry, CRA Article 14 procedure, WP-137 and WP-153 re-baselined | This dossier | G1, G4 (CRA), G7 (re-baseline) | Open |
| 2027-01-31 | P1 inventory: evidence envelope adopted, alert and provider access, series and taxonomy consolidation | This dossier | G2, G8 | Open |
| 2027-02-28 | P1 close: OSCAL 1.2.3, SSP, diff, build integrity, CBOM, vulnerability burn-down | This dossier | G3, G4, G5 | Open |
| 2027-03-31 | Knowledge backbone obligation index, stale-date linter and fixture-consistency check | This dossier | G7 | Open |
| 2027-06-30 | P2 remediate: ML-KEM, ML-DSA, SLH-DSA, HSM/KMS, WORM | This dossier | G6 | Open |
| 2027-12-02 | AI Act Annex III high-risk obligations (Chapter III Sections 1–3) apply | Reg (EU) 2026/1744 amending Art 113 | Annex IV documentation, logging, oversight ready if in scope | Not started |
| 2027-11-15 | Certify readiness (R4 phase P3 target, ahead of the 2027-12-02 Annex III applicability date) | This dossier | Independent review | Open |
| 2027-12-11 | CRA full application | Reg (EU) 2024/2847 recital 126 | Conformity, vulnerability handling, support period | Not started |
| 2027-12-31 | NIST: ECC below 384 bits disallowed, legacy verification excepted | NIST timelines | No new signatures on P-256 or Ed25519 | Open |
| 2028-08-02 | AI Act Annex I high-risk obligations apply (moved from 2027-08-02) | Reg (EU) 2026/1744 | Do not plan against the old date | Note |
| 2028-12-31 | NIST: RSA and P-384 and larger deprecated | NIST timelines | Migration plan for RSA estates | Open |
| 2030-12-31 | EU high-risk PQC migration complete | Commission roadmap | Complete high-risk migration | Open |
| 2032-12-31 | NIST: quantum-vulnerable algorithms generally disallowed | NIST timelines | Full migration | Open |

## 11.4 Owner-assigned rollout

| Phase | Dates | Owner | Exit criterion |
|---|---|---|---|
| P0 Enforce | 2027-01-02 to 2027-01-16 | Repository admin; compliance lead for the CRA procedure | Required checks populated and a real workflow emits each required context (including `trust-backbone` if adopted from PR #453); one approval required; bypass removed or time-limited; CRA Article 14 procedure published and drilled; WP-137 and WP-153 Edition 2 re-baselined; 425 vulnerabilities assigned an owner and SLA |
| P1 Inventory | 2027-01-17 to 2027-02-28 | Security engineering; platform; governance engineering | Evidence envelope adopted from one of #431, #435, #448, #453; CBOM per repository; OSCAL 1.2.3 with SSP and computed diff; Production build fixed with log attached; label-only signature sites and hardcoded 64-hex values removed; domain taxonomy reconciled; security-events and Vercel read access granted |
| P2 Remediate | 2027-03-01 to 2027-06-30 | Platform and security engineering; compliance lead | ML-KEM, ML-DSA, SLH-DSA integrated behind HSM/KMS; WORM readback and trusted time; obligation index, stale-date linter and fixture-consistency check live |
| P3 Certify readiness | 2027-07-01 to 2027-11-15 | Assurance lead with an independent reviewer | Independent reproduction of verification; OSCAL assessment-results populated without upgrading local evidence; readiness certified before the 2027-12-02 Annex III applicability date; HOLD lifted only on independent review |
| P4 Migrate high-risk | 2027-11-16 to 2030-12-31 | CISO with asset owners | Exit gates: (1) by 2027-12-31 ECC below 384 bits including P-256 and Ed25519 out of all new signature generation in high-risk use cases (NIST disallowance); (2) by 2028-12-31 RSA and P-384-and-larger migrated or an approved deprecation plan in place (NIST deprecation); (3) by 2030-12-31 high-risk use cases fully migrated off quantum-vulnerable algorithms (EU roadmap target), ahead of the 2032-12-31 NIST general disallowance |
| P5 Operate and review | 2031 onwards | CISO | Continuous review through the 2032-12-31 NIST disallowance and beyond |

# 12. Reusable daily dossier template

```text
<title>Daily [FICTIONAL] GIEN/Sentinel EU dossier — YYYY-MM-DD</title>
<abstract>Window, audience, hold/release determination, and evidence boundary. State that all synthetic values are [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].</abstract>
<content>
1. Executive determination
2. Scope, window, and evidence boundary
3. Authoritative EU and official technical sources
4. Repository and DevSecOps evidence (commits, PRs, rollups, deployments, ruleset, API limits, local runs, evidence package)
5. Systemic-risk telemetry indices (all coexisting simulated series, display table, formula, OSCAL diffs, interpretation)
6. Control domains 01–10, GIEN-ZTAI-02, OSCAL and OPA assessment
7. Post-quantum WORM and Merkle-DAG audit-ledger integrity (FIPS 203/204/205 mapping, NIST schedule, acceptance gates)
8. Control-plane assurance assessments (RSI, StaR-MoE, zk, RTEE/TEE/TPM, K8s/GitOps, ASA drift and Twin Panels, CFE-1.0/SGR-028/TLA+, Transcript Registry/IPV/zk voting, long horizon)
9. EU and multi-jurisdictional applicability matrix (EUR-Lex references only)
10. Application quality, dashboard and UX probing questions
11. Prioritized remediation, CI trust backbone and knowledge backbone plan (gaps, gates, timeline, rollout)
12. Reusable daily dossier template
13. Supervisory submission readiness certificate
14. Supervisory transmittal letter
15. Transmission package manifest
16. Phase I sealed-dossier status and long-horizon alignment
17. Next-window checklist
</content>
```

# 13. Supervisory submission readiness certificate

**Certificate status: NOT READY / HOLD.** This certificate is a document-control conclusion, not a regulatory approval. The package lacks authenticated production telemetry, deployment and provider logs for the failing Production deployments, cloud WORM receipts, hardware attestation, independent cryptographic verification, an executed RSI assurance result, a current approved OSCAL SSP/assessment-results package (historical draft assessment-results files exist but their plan references remain unresolved), a computed `Δ_OSCAL`, a cryptographic bill of materials, and a triage of the 425 open vulnerabilities. The simulated fixture GIEN-DOSSIER-2027-002 states "All channels GREEN" and "OSCAL 1.1.2 rev 1165 crosswalk stable across 16+ regimes"; that statement is [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] and is contradicted by the repository evidence in sections 4 to 8. No regulator should treat this dossier, or the simulated fixture, as proof of compliance, certification, production safety or systemic-risk measurement.

# 14. Supervisory transmittal letter

To the reviewing supervisory authority:

This package transmits the full daily engineering assessment, document ID GIEN-EU-PQC-RSI-2027-01-02-DAILY, covering the complete window 2027-01-01T09:00:00Z to 2027-01-02T09:00:00Z for a fictional GIEN/Omni-Sentinel/Sentinel v2.4 research environment. It records real EU legal and official technical sources — Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744, Regulation (EU) 2022/2554 and its register RTS (EU) 2024/2956, Directive (EU) 2022/2555, Regulation (EU) 2016/679, Regulation (EU) 2024/2847, Regulation (EU) 2019/881, Regulation (EU) 2024/1183, the Commission's coordinated PQC roadmap, and the NIST transition schedule of 30 December 2026 — but it does not assert that any cited regime applies to the repository owner or that any control is satisfied. Local tests, API readings and generated artifacts are identified as such. Missing production evidence is explicitly marked unavailable. Synthetic metrics are labeled [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] and must not be used as forecasts, legal conclusions, capital inputs or supervisory decisions. The window shows real remediation progress in code and no progress in enforcement: a ruleset contract, an evidence-envelope contract and a claim-lifecycle gate were proposed or added, while the live ruleset still requires no status check and no approval, Production deployment failed on every attempt, and nine unsigned direct pushes landed on `main`. The recommended disposition is HOLD pending authenticated evidence, a triaged vulnerability burn-down and independent review.

# 15. Transmission package manifest

| Item | Classification | Included |
|---|---|---:|
| This daily dossier (GIEN-EU-PQC-RSI-2027-01-02-DAILY) | `LOCAL_EXECUTION` plus `SIMULATION_ONLY` sections | Yes |
| Official-source URLs and findings (EUR-Lex, NIST CSRC) | `EXTERNAL_AUTHORITATIVE_REFERENCE` | Yes |
| Repository revision `5ad7882` (base of this change; last in-window revision `61c7cf7`) | `LOCAL_EXECUTION` | Yes |
| Validator, unit-test and pytest results from section 4.7 | `LOCAL_EXECUTION` | Yes |
| GitHub commit, PR, issue, check-rollup and deployment ledgers for the window | `LOCAL_EXECUTION` | Yes |
| Ruleset 3073436 configuration read at collection | `LOCAL_EXECUTION` | Yes |
| PR #453 and PR #448 proposed contracts (unmerged) | `DESIGN_ONLY` | Yes (described, not included) |
| Simulated fixture GIEN-DOSSIER-2027-002 and the three index series | `SIMULATION_ONLY` | Yes (labelled) |
| Vercel Production build log and project settings | `UNAVAILABLE` | No |
| CI workflow-run counts for the window | `UNAVAILABLE` (independent in-window sample in section 4.9) | Partial |
| Per-ecosystem vulnerability detail; code-scanning and secret-scanning counts | `UNAVAILABLE` (total 425 reported by GitHub) | No |
| Production telemetry | `UNAVAILABLE` | No |
| S3 Object Lock and Kafka receipts | `UNAVAILABLE` | No |
| HSM/KMS records | `UNAVAILABLE` | No |
| TEE/TPM/vTPM quote | `UNAVAILABLE` | No |
| Independent RSI assurance report | `UNAVAILABLE` | No |
| OSCAL 1.1.2 local artifacts | `LOCAL_EXECUTION` | Yes |
| OSCAL SSP and assessment-results | Two historical 1.1.2 assessment-results drafts exist; both are pending an unresolved assessment plan. No current validated SSP/package. | No |
| OSCAL 1.2.3 compatibility evidence | `DESIGN_ONLY` / open gap | No |
| CBOM | Not present | No |

# 16. Phase I sealed-dossier status and long-horizon alignment

**[FICTIONAL] Phase I sealed-dossier status: SIMULATION-ONLY TEMPLATE, NOT SEALED PRODUCTION EVIDENCE.** The simulated corpus now contains sealed windows 361–2027-002, the latest being GIEN-DOSSIER-2027-002 with Merkle root `0x4b633aff…` chained to `0xfdbcf098…`; these are fixture values. The 2026–2035 roadmap may be used for staged research and control implementation. References to Phase VI-δ, Phase XI, Ω-GAR, civilizational compute governance, SGR-028, CFE-1.0 and the "Galactic Treaty Framework" are long-horizon fictional research architecture. They must remain segregated from legal obligations, production claims and supervisory findings; where a simulated display lists fictional regimes beside real ones (section 6.4), the fiction label must be attached to each entry. The only real dated obligations that bind this estate's planning are the EU instruments in section 9 and the NIST schedule in section 3.1. No extrapolation from this repository supports a 2035–2100+ forecast.

# 17. Next-window checklist

- [x] Run the governance validator and its unit tests on the base `5ad7882` (15 reports passed; this dossier did not exist there) and on the tree of this pull request (16 reports passed with this dossier registered); 22 unit tests OK and 249 pytest tests OK.
- [x] Run the local assurance and repository tests (`pytest governance_artifacts` — 11 passed: 7 ML-DSA-65 harness, 4 SARA/ACR routing; `pytest tests` — 246 passed).
- [x] Inspect the ruleset and record the enforcement gap (empty required checks, zero approvals, bypass actor unchanged, nine unsigned direct pushes).
- [x] Record the in-window draft contracts (PR #453 ruleset-as-code, Rego policy, evidence sealer, tests; PR #448 evidence envelope) and note they are unmerged.
- [x] Re-verify NIST transition pages (HTTP 200 on 2027-01-02) and check EUR-Lex ELI reachability (HTTP 202 edge challenge; content carried from 2027-01-01).
- [x] Record the 425 reported vulnerabilities, the two new P0 issues (#454, #455) and the independent re-performance figures.
- [ ] Attach the Vercel Production build log and project settings; connect the Vercel connector or provide a read-only token.
- [ ] Apply a ruleset with populated `required_status_checks`, one required approval and no `always` bypass; add a workflow that emits every required context.
- [ ] Grant the GitHub App security-events read permission and record alert counts for the window.
- [ ] Triage the 425 open vulnerabilities and publish a CRA Article 14 procedure and drill.
- [ ] Adopt one signed evidence envelope contract and retire competing proposals #431, #435, #448, #453.
- [ ] Produce two immutable normalized OSCAL snapshots and run the diff tool; run `oscal-diff` on push as well as pull requests and make it required.
- [ ] Supply/approve the assessment plan, create and validate a current SSP, update the two historical assessment-results drafts with current evidence and resolved references, then test OSCAL 1.2.3 compatibility.
- [ ] Produce a CBOM and replace the eight IR 8547 citations and the eight `mldsa87_` label sites; remove the hardcoded 64-hex value from `webapp/src/data/dossier-2027-001.ts`.
- [ ] Re-baseline WP-137 and its governing WP-153 Edition 2 against Regulation (EU) 2026/1744 and the NIST 2026-12-30 schedule.
- [ ] Reconcile the two domain taxonomies (sealed dossier text vs `dossier-2027-001.ts`).
- [ ] Consolidate the three simulated index series into one versioned, labelled methodology and stop the fixture naming unimplemented algorithms.
- [ ] Execute RSI pilot gates or retain plan-only status.
- [ ] Obtain independent review before changing HOLD status.

</content>
