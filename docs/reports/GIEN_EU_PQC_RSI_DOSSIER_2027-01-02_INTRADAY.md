<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>Intraday GIEN/Sentinel EU Regulatory Compliance and Systemic-Risk Dossier — 2027-01-02 (GIEN-EU-PQC-RSI-2027-01-02-INTRADAY, partial-window edition)</title>
<abstract>This regulator-ready INTRADAY / PARTIAL-WINDOW edition (document ID GIEN-EU-PQC-RSI-2027-01-02-INTRADAY) covers the partial window from 2027-01-01T09:00:00Z to the authoring cutoff at approximately 2027-01-01T20:00:00Z, roughly 11 hours of a 24-hour cadence period. It is not the full 2027-01-02 daily close, which remains with the scheduled daily run. It covers the fictional [FICTIONAL] GIEN/Omni-Sentinel/Sentinel v2.4 research program and separates real EU legal and official technical sources from repository-local evidence, design-only controls, unavailable production evidence, and deterministic synthetic values. No live production telemetry, authenticated deployment log, cloud WORM readback, HSM/KMS custody proof, hardware attestation quote, regulator API, or human approval was accessed. Every synthetic metric and status in this document is labeled [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].</abstract>
<content>

# 1. Executive determination

**Determination: HOLD — NOT READY FOR PRODUCTION OR REGULATORY SUBMISSION.**

This is an **intraday, partial-window edition** requested between the 09:00 UTC daily closes. The window runs from 2027-01-01T09:00:00Z to the authoring cutoff at approximately 2027-01-01T20:00:00Z (about 11 hours, 45.8% of a 24-hour cadence period). Collection ran from 19:52Z to 20:05Z against `main` at commit `61ff01d4342a97047fc906c52e99ed7530c9dfba`; drafting began at about 20:01Z and the file was first committed at 20:36Z. The final observation, GitHub's response to the 20:05Z push, falls five minutes after the 20:00Z cutoff and is labelled a post-cutoff snapshot throughout; it is not treated as window evidence. The full 2027-01-02 daily close is not superseded, not anticipated, and not modified here; it remains with the scheduled daily run, and no schedule was changed in this window.

The partial window produced substantial repository activity and a clear split between passing automated checks and absent enforcement:

1. **Thirteen commits landed on `main` in the window: four GitHub-created squash merges and nine unsigned direct pushes.** The four GitHub-created commits are the squash merges for PRs #446 (`f422a66`), #445 (`af5dca1`), #447 (`e3be9d2`) and #451 (`61ff01d`); each carries a signature (`%G?` = `E`) that cannot be verified locally because the key is not in the local keyring. The nine unsigned commits (0249283, efd859e, 156f23c, 9937c02, c4d6f13, 1971a1f, 8e0636e, d694dce, c3b888f) are single-parent commits pushed directly to `main` under the owner's local git identity, on top of a ruleset that requires pull requests and signed commits, using its `always` bypass actor. GitHub also records two of those nine, `c4d6f13` and `1971a1f`, as the merge commits for PRs #450 and #449 because it detected the PR content on `main` after the direct push; it did not create or sign them.
2. **The active ruleset still has no merge gate and no approval requirement.** Ruleset 3073436 "#First Ruleset" (active, updated 2026-12-31T18:39:13+06:30) carries `required_status_checks: []` with strict policy enabled, `required_approving_review_count: 0`, and a repository-role bypass actor with `bypass_mode: always`.
3. **Check rollup on `61ff01d` is 33 SUCCESS, 1 SKIPPED, 1 ACTION_REQUIRED, plus a failing Vercel commit status.** The skipped context is `oscal-diff`; the action-required context is Debricked "Vulnerability analysis", a repository-wide broken app installation recorded as pre-existing; the Vercel status is FAILURE.
4. **Vercel Production deployments failed twice in the window and every Preview deployment succeeded.** Production deployments at 16:41:23Z (commit `d694dce`) and 19:15:18Z (commit `61ff01d`) both report FAILURE. Ten Preview deployments between 16:34:12Z and 19:44:25Z report SUCCESS. GitHub Pages deployed `61ff01d` successfully at 19:15:59Z. The Production failure root cause is `UNAVAILABLE`: no Vercel account is connected to this session and no provider build log was obtainable.
5. **Window-level GitHub telemetry is partly unavailable, and a real security signal surfaced just after the cutoff.** CI workflow-run counts for the window and code-scanning and secret-scanning alert counts could not be retrieved (REST rate limit, and HTTP 403 "Resource not accessible by integration" for the alert endpoints), and are recorded as `UNAVAILABLE`, not estimated. GitHub's response to the branch push at 20:05Z, five minutes after the cutoff, reported an **elevated number of open Dependabot alerts on the default branch, including critical-severity alerts**. This is a post-cutoff snapshot, not window evidence. The exact counts and severity breakdown are withheld from this public report because they were disclosed to a collection identity that is not permitted to read the alert endpoint.
6. **NIST accelerated the cryptographic transition on 2026-12-30, before this window opened (pre-window context).** The new NIST CSRC notice "Accelerating Cryptographic Algorithm Transition Timelines" and the replacement timelines page state that the published statuses supersede NIST IR 8547 and SP 800-131A: ECC curves below 384 bits including P-256 and Ed25519 are deprecated now and disallowed after 2027-12-31 (legacy verification exception); RSA and P-384-and-larger become deprecated after 2028-12-31; all quantum-vulnerable algorithms are planned to be disallowed after 2032-12-31. Eight repository files still cite NIST IR 8547, and the local PQC harness names a hybrid Ed25519 + ML-DSA envelope as out of scope — that hybrid design needs re-review because Ed25519 is deprecated as of 2026-12-30. NIST's transition table does allow an algorithm whose signature-generation use is disallowed to remain one component of a dual signature when another component is approved, and ML-DSA is approved; excluding Ed25519 from new hybrid profiles is therefore a conservative design choice, not a NIST prohibition.
7. **The real code inventory is narrower than the simulated display.** Real, runnable local code exists for an ML-DSA-65 in-memory evidence harness, a seeded MoE routing stabiliser (SARA/ACR), Circom/Groth16 proof circuits, TLA+ specifications, OPA/Rego policy modules, and OSCAL 1.1.2 catalogs and crosswalk generators. No Kubernetes or GitOps manifests; the only attestation code is a 30-line Go stub, `tee_tpm_attestation.go`, whose `AttestationProvider.VerifyPCRMatch` compares an in-memory `PCRValues` map against an expected map and which does not compile as committed (unused `crypto/sha256` import); there is no TPM quote or vTPM verification. No Merkle-DAG implementation, no Transcript Registry or Intervention Proof Verifier runtime, no ML-KEM or SLH-DSA implementation, no cryptographic bill of materials, and no OSCAL SSP or assessment-results instance were found in code.
8. **Local execution in this window passed.** `python3 tools/validate_governance_reports.py --json` passed for 15 reports, the index, the manifest and the schema; `python3 -m unittest tool_tests.test_validate_governance_reports` ran 22 tests OK; `python3 -m pytest governance_artifacts -q` ran 11 tests OK in 1.32 s (7 ML-DSA-65 harness tests and 4 SARA/ACR routing tests). This dossier is registered in the validator's report rules with its required section anchors, and is listed in the report inventory manifest and the README index, so it is one of the 15 validated reports.
9. **The CI trust and knowledge backbone plan is stale against the amended AI Act.** `GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md` (WP-137, 2026-12-03) and its governing addendum `GIEN_BACKBONE_PLAN_EDITION2.md` (WP-153 Edition 2.0, 2026-12-06, which states that it governs where the two differ) still plan against the original AI Act dates (Annex III 2026-08-02, Annex I 2027-08-02). Regulation (EU) 2026/1744 moved the Chapter III Section 1–3 obligations to 2027-12-02 (Annex III) and 2028-08-02 (Annex I). Plans dated 2026-12-03 and 2026-12-06 that still carry the pre-Omnibus dates are themselves a finding.
10. **The simulated daily fixture conflicts with the real window on one point and leaves another unverified.** `GIEN_Daily_Dossier_2027-01-01.md` (GIEN-DOSSIER-2027-001) displays "signed commits" and "zero drift outside OPA envelope" alongside 100% GREEN domains. The "signed commits" line is contradicted by the real window: nine of thirteen commits are unsigned. The "zero drift outside OPA envelope" line is unverified: no OPA evaluation ran in the window, there is no policy bundle or decision-log digest, and the `oscal-diff` job is skipped, so no execution evidence supports or disproves it. Fixture text must not be read as a description of this repository's state.

The principal decision blockers are:

1. No authenticated production telemetry or operational feed was supplied; every index, domain, attestation, proof, ledger and panel value in this document is a simulated placeholder or not computed.
2. Vercel Production deployments fail and the provider log is not reachable from this session; Preview deployments succeed, so the failure is specific to the Production build path or configuration, not to the source tree alone.
3. Branch protection is declared but not enforced: empty required status checks, zero required approvals, and an `always` bypass actor that was exercised nine times in eleven hours by direct pushes, none of them signed.
4. The PQC harness is an in-memory ML-DSA-65 software test using a pure-Python library; it is not a validated module, not WORM storage, and does not implement ML-KEM or SLH-DSA.
5. NIST IR 8547, still cited in eight repository files, has been superseded; the estate's cryptographic roadmap has no algorithm inventory. The EU roadmap's end-2026 start-of-transition date is policy guidance for Member States, not a statutory deadline on the estate, and it passed on 2026-12-31 without an inventory here.
6. OSCAL artifacts remain at 1.1.2; OSCAL 1.2.3 is a compatibility target; `Δ_OSCAL` is not computed because the diff job is skipped and no reproducible normalized snapshot pair is supplied.
7. RSI, StaR-MoE, RTEE/TEE attestation, GitOps, Transcript Registry, IPV, zk voting and CFE-1.0/SGR-028 materials are fictional constructs, specifications, fixture data or prose only; no pilot, independent assurance, hardware quote or production trace exists.

# 2. Scope, window, and evidence boundary

| Field | Value |
|---|---|
| Document ID | `GIEN-EU-PQC-RSI-2027-01-02-INTRADAY` |
| Edition type | **INTRADAY / PARTIAL-WINDOW** — not a full daily close |
| Reporting cadence | Daily 09:00 UTC supervisory window; this is an off-cadence intraday edition |
| Evaluation window | 2027-01-01T09:00:00Z — 2027-01-01T20:00:00Z (authoring cutoff) |
| Window completeness | Approximately 11 h 00 min of 24 h (≈ 45.8%), partial |
| Collection interval | 2027-01-01T19:52:00Z — 2027-01-01T20:05:00Z (drafting began ~20:01Z; the 20:05Z push-response observation is post-cutoff) |
| Publication boundary | First commit on the PR branch at 2027-01-01T20:36:27Z; the evaluation cutoff is 20:00Z. Observations made after 20:00Z, including the 20:05Z push response, are labelled post-cutoff snapshots and are not treated as window evidence |
| Repository | `https://github.com/OneFineStarstuff/OneFineStarstuff.github.io` |
| Branch / revision | `main` / `61ff01d4342a97047fc906c52e99ed7530c9dfba` |
| Companion prior edition | `docs/reports/GIEN_EU_PQC_RSI_DOSSIER_2027-01-01_DAILY.md` (daily close for 2026-12-31T09:00Z — 2027-01-01T09:00Z) |
| Supersedes | Nothing. The 2027-01-02 full daily close remains with the scheduled run. |
| Classification | Public supervisory demonstration. Not legal advice, not a conformity assessment, not a filing. |
| Evidence classes | `EXTERNAL_AUTHORITATIVE_REFERENCE`, `LOCAL_EXECUTION`, `DESIGN_ONLY`, `SIMULATION_ONLY`, `UNAVAILABLE`, `NOT_CONNECTED` |
| Production telemetry | `UNAVAILABLE` |
| Authenticated deployment/provider log | `UNAVAILABLE` — Vercel connector `NOT_CONNECTED` (login required); only GitHub-posted deployment statuses were read |
| Cloud Object Lock readback | `UNAVAILABLE` |
| HSM/KMS custody evidence | `UNAVAILABLE` |
| TEE/TPM/vTPM quote | `UNAVAILABLE` |
| Independent assurance | `UNAVAILABLE` |
| CI workflow-run counts for the window | `UNAVAILABLE` — GitHub REST core API rate-limited during collection; GraphQL exposes no workflow-run list |
| Security alert counts | Partly available: GitHub's post-cutoff push response at 20:05Z reported an elevated number of open Dependabot alerts on the default branch, including critical-severity alerts; exact counts and severity breakdown withheld from this public report; per-ecosystem detail and code-scanning and secret-scanning counts `UNAVAILABLE` (HTTP 403 "Resource not accessible by integration" and rate limit) |

**Evidence labels used in this document.** `EXTERNAL_AUTHORITATIVE_REFERENCE` means retrieved from an official source (EUR-Lex, NIST CSRC) during this collection. `LOCAL_EXECUTION` means produced by a command run in this session on the stated revision. `DESIGN_ONLY` means a specification, schema, policy or contract that has not been executed against production. `SIMULATION_ONLY` means deterministic fixture output, badged **[SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]**. `UNAVAILABLE` means no permitted source settled the question. `NOT_CONNECTED` means a connector exists but is not authenticated.

All occurrences of `GIEN`, `Omni-Sentinel`, `Sentinel v2.4`, GIEN phases, GIEN control domains 01–10, GIEN-ZTAI-02, StaR-MoE, RTEE, SGR-028, CFE-1.0, Ω-GAR, fictional treaties, and fictional systemic-risk indices are **[FICTIONAL] research constructs** unless explicitly tied to a real source. They are not EU institutions, statutory obligations, certifications, supervisory approvals, or live infrastructure. No live production, model, proof, attestation or ledger feed exists in the evidence boundary.

# 3. Authoritative EU and official technical sources

This section records real sources retrieved or re-verified during this window. Applicability still depends on the actual legal entity, product, role, intended purpose, processing, jurisdiction, and competent-authority interpretation.

| Source | Relevant point for assessment | Qualification |
|---|---|---|
| [Regulation (EU) 2024/1689 — AI Act, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng) | Risk management, automatic logging, transparency, human oversight, accuracy/robustness/cybersecurity, and Annex IV technical documentation apply where the system is an AI system within the Act and the applicable risk class. | Do not infer high-risk or GPAI status from the fictional platform name. Confirm provider/deployer role, intended purpose, scope and classification. |
| [Regulation (EU) 2026/1744 — Digital Omnibus on AI, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng) | Amends Article 113 of Regulation (EU) 2024/1689: Chapter III Sections 1–3 apply from **2 December 2027** for Article 6(2)/Annex III high-risk systems and from **2 August 2028** for Article 6(1)/Annex I systems; Articles 102–110 apply from 27 July 2026; new Article 5 prohibitions and Article 50(2) synthetic-content marking transition for systems placed on the market before 2 August 2026 apply from **2 December 2026**. | Amending regulation in force; exact scoping and transitional effects require counsel. Planning documents in this repository still carry the pre-Omnibus dates. |
| [Regulation (EU) 2022/2554 — DORA, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng) | ICT risk management, incident reporting, resilience testing, third-party risk; Article 28(3) requires the register of information on contractual arrangements with ICT third-party providers to be maintained and updated. | A repository is not a DORA assessment; entity-level governance and evidence are required. |
| Commission Delegated Regulation (EU) 2024/2956 — DORA register of information RTS | Specifies the content and format of the Article 28(3) register. | Cited from the prior-window R4 collection; not re-fetched in this window. |
| [Directive (EU) 2022/2555 — NIS2, EUR-Lex](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng) | Management oversight, all-hazards cyber-risk measures, vulnerability handling, incident reporting, supply-chain and systemic-risk considerations. | Applicability depends on entity category, sector, size, national transposition and competent authority. |
| Commission Implementing Regulation (EU) 2024/2690 — NIS2 technical requirements | Specifies technical and methodological requirements for cyber-risk management measures. | Cited from the prior-window R4 collection; not re-fetched in this window. |
| [Regulation (EU) 2016/679 — GDPR, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679) | Accountability, minimisation, integrity/confidentiality, security of processing, DPIAs, safeguards for solely automated decisions. | Apply only where territorial and material scope and personal-data processing are present. |
| [Regulation (EU) 2024/2847 — Cyber Resilience Act, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) | Recital 126: applies from 11 December 2027, except the reporting obligations on actively exploited vulnerabilities and severe incidents, which apply from **11 September 2026**, and the notification of conformity assessment bodies from 11 June 2026. Article 14(2): early warning within 24 hours, vulnerability notification within 72 hours, final report no later than 14 days after a corrective or mitigating measure is available; Article 14(3)–(4): severe-incident early warning within 24 hours and final report within one month. | Reporting duties have been live for 112 days at the window close (11 September 2026 to 1 January 2027). Product scope, manufacturer role and reporting duty are unconfirmed for this estate. |
| [Regulation (EU) 2019/881 — Cybersecurity Act, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2019/881/oj/eng) | ENISA mandate and European cybersecurity certification framework; assurance levels and lifecycle properties. | Certification schemes do not automatically apply to this repository. |
| [Regulation (EU) 2024/1183 — eIDAS 2, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/1183/oj/eng) | Electronic identification, authentication and trust services; digital identity wallet context. | Cited from the prior-window R4 collection; not re-fetched in this window. |
| [European Commission coordinated PQC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) | Coordinated, timely PQC migration; inventory and prioritisation of high-risk use cases. Commission policy position: Member States should start the transition by the end of 2026 and complete high-risk use cases no later than the end of 2030. | Policy roadmap addressed to Member States, not a blanket private-sector statutory deadline. The end-2026 start-of-transition date is guidance, not a statutory obligation on this estate; it passed on 2026-12-31 with no inventory in this repository, which is a gap against the guidance rather than a breach of a deadline. |
| [European Commission PQC policy page](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography) | EU migration planning and Member State coordination context. | Planning context, not a conformity certificate. |
| [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) | Key encapsulation / key-establishment primitive. | Technical standard, not EU law; not implemented in this repository. |
| [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) | Digital-signature primitive. | Technical standard; a pure-Python library call is not a validated module or production evidence. |
| [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) | Stateless hash-based digital-signature primitive. | Technical standard; not implemented in this repository. |
| [NIST CSRC news, 30 December 2026 — Accelerating Cryptographic Algorithm Transition Timelines](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition) | Follow-up joint statement by ODNI, ONCD, NSA, CISA and NIST on PQC; revised transition schedule that supersedes SP 800-131A and NIST IR 8547. | Retrieved live in this window. Technical standard-setting, not EU law. |
| [NIST Crypto Transitions — timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) | Last updated 30 December 2026. Machine-readable status files: `crypto-status.json` (dataset version 0.1.0, schema 0.3.0) and `crypto-status-transitions.csv`. Cites Executive Order 14412 "Securing the Nation Against Advanced Cryptographic Attacks". | Retrieved live in this window. |

## 3.1 NIST transition acceleration of 30 December 2026 and its effect on this estate

The notice, the replacement timelines page, and the machine-readable status file were fetched on 2027-01-01 and agree on the following schedule:

- **Now (as of 2026-12-30):** elliptic-curve algorithms on curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated** — migrate off them now. Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are **disallowed**.
- **After 2027-12-31:** those ECC curves are **disallowed** for signature generation, except for legacy verification of existing signatures and recomputation of keys for already-protected information. The transition table also allows an algorithm whose signature-generation use is disallowed to remain one component of a dual signature when the other component is approved (ML-DSA is approved).
- **After 2028-12-31:** other quantum-vulnerable public-key algorithms, including RSA and P-384 and larger curves, become **deprecated**.
- **After 2032-12-31:** quantum-vulnerable algorithms are planned to be **generally disallowed**.
- The page states these statuses and dates **supersede SP 800-131A and NIST IR 8547**, and cites Executive Order 14412.

Effect on this estate, recorded plainly:

| Observation | Evidence class | Consequence |
|---|---|---|
| Eight repository files still cite NIST IR 8547: `GIEN_Daily_Dossier_2026-12-05_R1.md`, `GIEN_Daily_Dossier_EU_Compliance_2027-01-01.md`, `GIEN_PQC_STANDARDS_ADDENDUM.md`, `GIEN_SENTINEL_V24_UNIFIED_GOVERNANCE_ARCHITECTURE_2026_2035.md`, `docs/reports/NAVIGATING_AI_SAFETY_GLOBAL_GOVERNANCE_SENTINEL_V24.md`, `docs/reports/SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035.md`, `docs/reports/SENTINEL_AI_GOVERNANCE_PLATFORM_MASTER_BLUEPRINT_2026_2035_EDITION_2.md`, `GIEN_Daily_Dossier_EU_Compliance_2027-01-01_R3.md`. | `LOCAL_EXECUTION` (grep on `61ff01d`) | Superseded standard cited in governance documents; must be re-baselined to the 2026-12-30 schedule. |
| `governance_artifacts/kafka/pqc_worm_logger_v2.py` docstring names "hybrid Ed25519 + ML-DSA signatures" as out of scope. | `LOCAL_EXECUTION` | The hybrid design must be re-reviewed: Ed25519 is deprecated now and standalone Ed25519 signature generation is disallowed after 2027-12-31 except for legacy verification. NIST still allows a disallowed-generation algorithm as one component of a dual signature alongside an approved algorithm such as ML-DSA, so Ed25519 + ML-DSA is not prohibited; excluding Ed25519 from new profiles is this dossier's conservative choice, and the docstring should state which policy applies. |
| No cryptographic bill of materials, no algorithm inventory, no key/certificate inventory. | `UNAVAILABLE` | The EU roadmap's end-2026 start-of-transition date (inventory and prioritisation of high-risk use cases) is policy guidance for Member States, not a statutory deadline on the estate; it passed on 2026-12-31 with no inventory here. |
| ML-KEM (FIPS 203) and SLH-DSA (FIPS 205) are not implemented; ML-DSA-65 exists only as a pure-Python local harness. | `LOCAL_EXECUTION` / `DESIGN_ONLY` | The estate has no production post-quantum primitive in any direction. |

# 4. Repository and DevSecOps evidence

All times are UTC on 2027-01-01 unless stated. Sources: git history and signature status on the local clone at `61ff01d`; GitHub GraphQL and REST responses retrieved 19:52Z–20:05Z; the 20:05Z push-response observation is post-cutoff. The GitHub REST core API was intermittently rate-limited during collection; GraphQL succeeded.

## 4.1 Commit ledger for the window (13 commits on `main`)

| Time | Commit | Subject | Signature | Landing path |
|---|---|---|---|---|
| 09:33:37Z | `f422a66` | WP-220 GIEN-DOSSIER-2027-001 (#446) | `E` (signature present, unverifiable locally) | GitHub squash merge of PR #446 |
| 10:09:07Z | `af5dca1` | EU dossier Rev 2 (#445) | `E` (signature present, unverifiable locally) | GitHub squash merge of PR #445 |
| 13:40:37Z | `e3be9d2` | WP-222 webapp fixtures 2027-001 (#447) | `E` (signature present, unverifiable locally) | GitHub squash merge of PR #447 |
| 15:59:13Z | `0249283` | GIEN-EU-2027-002 intraday R3 dossier | `N` unsigned | Direct push to `main` |
| 16:01:18Z | `efd859e` | R3 gate outcome | `N` unsigned | Direct push to `main` |
| 16:16:37Z | `156f23c` | R4 dossier, README, `gienData.ts`, assurance requirements | `N` unsigned | Direct push to `main`; tree-identical to PR #449 branch commit `ae69580` |
| 16:28:02Z | `9937c02` | R4 independent collection, `gien-platform` CI workflow and test | `N` unsigned | Direct push to `main`; same change as PR #450 branch commit `37df525`, on top of `1971a1f` |
| 16:28:13Z | `c4d6f13` | `gien-platform/package-lock.json` (lockfile guard) | `N` unsigned | Direct push to `main`; GitHub also records it as the merge commit of PR #450 after detecting the content on `main` |
| 16:32:07Z | `1971a1f` | R4 corrections | `N` unsigned | Direct push to `main`; tree-identical to PR #449 branch head `d9ea95d` and recorded by GitHub as the merge commit of PR #449 |
| 16:32:45Z | `8e0636e` | README canonical declaration | `N` unsigned | Direct push to `main` |
| 16:41:06Z | `d694dce` | 2026-12-06 GIEN supervisory dossier and unified suite index | `N` unsigned | Direct push to `main` |
| 16:46:21Z | `c3b888f` | 2027-01-01 EU PQC RSI daily dossier | `N` unsigned | Direct push to `main` |
| 19:15:10Z | `61ff01d` | Record verified PQC assurance test in daily dossier (#451) | `E` (signature present, unverifiable locally) | GitHub squash merge of PR #451 |

Signature status is git's `%G?` field on the local clone: `E` means a signature is present but cannot be verified locally because the signing key is not in the local keyring, so this dossier makes no claim that those four signatures are valid; `N` means no signature. The ledger reconciles as 13 = 4 GitHub-created squash merges (signature present, unverifiable locally) + 9 unsigned single-parent direct pushes. The nine direct pushes went through the `always` bypass actor described in section 4.5; two of them, `c4d6f13` and `1971a1f`, were later recorded by GitHub as the merge commits of PRs #450 and #449 respectively.

## 4.2 Pull request ledger for the window

| PR | Action | Time | Detail |
|---|---|---|---|
| #445 | Merged | 10:09:08Z | EU dossier Revision 2. |
| #446 | Merged | 09:33:38Z | WP-220 GIEN-DOSSIER-2027-001 daily dossier. |
| #447 | Merged | 13:40:38Z | WP-222 webapp fixtures for 2027-001. |
| #449 | Merged | 16:32:19Z | "Add GIEN Daily EU Compliance Dossier (2027-01-01, Revision 4) and fix PQC labels", head branch `eu-compliance-pqc-dossier-a79a974ae2`, 2 commits (`ae69580`, head `d9ea95d`), 5 files. `mergeCommit` `1971a1f` is an unsigned commit already pushed directly to `main`; its tree is identical to head `d9ea95d`. |
| #450 | Merged | 16:32:26Z | "Add EU compliance dossier and CI governance lockfile", head branch `daily-compliance-dossier-af83a0795f`, 2 commits (`37df525`, head `4794122`). `mergeCommit` `c4d6f13` is an unsigned direct push to `main` whose sole change is `gien-platform/package-lock.json`. |
| #451 | Merged | 19:15:12Z | "Record verified PQC assurance test in daily dossier", created 16:48:56Z, 7 commits, head `9528872`, +22/−16, 3 files. Merged by the repository owner. Reviews: bots only (gstraccini DISMISSED, chatgpt-codex-connector COMMENTED, sourcery-ai COMMENTED twice, secure-code-warrior COMMENTED); `reviewDecision` empty, so no human approval was recorded. |
| #448 | Opened, still open | 13:41:51Z | WP-223 "Add the PQC signed evidence envelope contract", 14 files including JSON schemas, a contract document and a validation workflow; design-only schemas, no production signer. |
| #220 | Closed unmerged | 19:09:49Z | Owner comment at 19:09:48Z: closed as superseded because `main` already carries exactly one title/abstract/content wrapper in each of the six files the branch touches (1/1/1 per file, all reports passing the validator); the branch would have prepended a second set of wrappers. Issue #158 remains open (updated 19:09:58Z). |
| #438 | Closed unmerged | 14:30:45Z | WP-219 GIEN-DOSSIER-2026-365. |

Other open pull requests are stale or conflicting and were left untouched; the API returned 100 open pull requests, the oldest from October 2026. Competing PQC envelope proposals #431, #435 and #448 remain open and unreconciled. PR #451 content, as merged: replaced the stale "pytest unavailable" statement in the 2027-01-01 daily dossier, recorded the repository-declared assurance dependency installation and the 7 passing local PQC v2 tests, refreshed the dossier revision, defined pass/fail before the `solc` install step, moved helpers above the block, fixed an SC2002 shellcheck finding, installed pinned `solc` 0.8.26 through `npm ci` when `contracts/node_modules/solc` is missing, and corrected the `RUNNABLE_ASSURANCE.md` test count. Its own evidence-boundary statement is accurate: it verifies only the in-memory ML-DSA-65 software harness and retention-metadata tamper behaviour, not Kafka/S3 Object Lock WORM, HSM/KMS custody, hybrid PQC production signing, hardware attestation or regulatory compliance.

## 4.3 Check rollup on `61ff01d` (35 contexts, GraphQL)

| Result | Count | Contexts |
|---|---:|---|
| SUCCESS | 33 | `run-lint`, `runnable-assurance` (19:16:49Z), Sentinel Governance Gates, `gien-trust-gates` determinism / crosswalk / reproducible-build / e2e / release-gate, CodeQL actions, go, js-ts, python, Python CI, Makefile CI, Docker Image CI, Governance Artifact Validation, Governance Docs Lint, Jekyll, Next.js, Deno, webpack, `pages-build-deployment` deploy, and status contexts DeepSource JavaScript / Python / Shell, pre-commit.ci, GStraccini Checks Commit, Socket Security |
| SKIPPED | 1 | `oscal-diff` |
| ACTION_REQUIRED | 1 | Debricked "Vulnerability analysis" (19:15:15Z) — broken app installation, repository-wide, pre-existing, not caused by the commit |
| FAILURE | 1 status | Vercel commit status |

The passing `runnable-assurance` context matters: it executed `run_runnable_assurance.sh` on the merged commit, which installs the pinned Solidity compiler when missing and runs the local assurance tests. That is real CI execution evidence for the harness behaviour and nothing more.

## 4.4 Deployment ledger for the window (GitHub Deployments API via GraphQL)

| Time | Environment | Provider | Result | Commit | Notes |
|---|---|---|---|---|---|
| 16:34:12Z | Preview | Vercel | SUCCESS | `a1b96a9` | PR preview |
| 16:41:23Z | Production | Vercel | **FAILURE** | `d694dce` | `https://v0-one-fine-starstuff-github-n9y2fyb6m.vercel.app` |
| 16:42:06Z | github-pages | GitHub | INACTIVE | `d694dce` | Superseded |
| 16:47:07Z | github-pages | GitHub | INACTIVE | `c3b888f` | Superseded |
| 16:49:09Z | Preview | Vercel | SUCCESS | `fb4dc93` | PR preview |
| 18:14:17Z | Preview | Vercel | SUCCESS | `9cfeb9d` | PR preview |
| 18:30:24Z | Preview | Vercel | SUCCESS | `9692f50` | PR preview |
| 18:37:40Z | Preview | Vercel | SUCCESS | `1d69a4e` | PR preview |
| 18:46:44Z | Preview | Vercel | SUCCESS | `cbee15e` | PR preview |
| 18:53:28Z | Preview | Vercel | SUCCESS | `6e23816` | PR preview |
| 19:08:53Z | Preview | Vercel | SUCCESS | `579419e` | PR preview |
| 19:12:38Z | Preview | Vercel | SUCCESS | `9528872` | PR #451 head |
| 19:15:18Z | Production | Vercel | **FAILURE** | `61ff01d` | Production alias for current `main` |
| 19:15:45Z | github-pages | GitHub | SUCCESS (19:15:59Z) | `61ff01d` | `https://onefinestarstuff.github.io/` |
| 19:44:25Z | Preview | Vercel | SUCCESS | `e8957c701` | PR #217 head |

Production Vercel deployments: 2 attempted, 2 failed. Preview Vercel deployments: 10 observed, 10 succeeded. GitHub Pages: 1 success on the current revision. The pattern — Preview green, Production red, on two different commits — points to the Production build configuration (build command, output directory, environment binding, or root directory) rather than to the source tree, but that is an inference from status alone: the Vercel build log, the project's Production settings, and the environment variable set are `UNAVAILABLE` because the Vercel connector requires login and no provider token is present in this session.

## 4.5 Branch protection and ruleset configuration against observed behaviour

Ruleset 3073436 "#First Ruleset" is active and was last updated 2026-12-31T18:39:13+06:30 (12:09:13Z), i.e. before the window opened. Its rules are: deletion, non-fast-forward, creation, update, required linear history, required signatures, pull request, code scanning (CodeQL, security alerts threshold high or higher, alerts threshold errors), code quality (all), Copilot code review on push, code coverage, and required status checks. The operative settings are:

| Setting | Value | Effect |
|---|---|---|
| `required_status_checks.required_status_checks` | `[]` | No status check is required to merge; the 33 passing contexts on `61ff01d` are informational. |
| `strict_required_status_checks_policy` | `true` | Vacuous while the list is empty. |
| `do_not_enforce_on_create` | `true` | Creation bypasses. |
| `required_approving_review_count` | `0` | No human approval is required; PR #451 merged with bot reviews only. |
| `require_code_owner_review` | `true` | Vacuous without a required reviewer count and without a CODEOWNERS file. |
| `require_last_push_approval` | `true` | Vacuous at zero approvals. |
| `dismiss_stale_reviews_on_push` | `true` | Applies to bot reviews. |
| `bypass_actors` | one entry: `actor_id` 5, `actor_type` RepositoryRole, `bypass_mode` `always` | The repository-role actor can bypass every rule at will; nine unsigned direct pushes in the window exercised this, including the two commits GitHub records as the merge commits of PRs #449 and #450. |

Finding: the ruleset expresses the right intent and enforces nothing that matters at merge time. The estate's own 2027-01-01 daily dossier recorded the same gap; it was not remediated in this window, and the nine direct pushes made it operationally material. None of the nine direct pushes carries a signature; the four GitHub-created squash merges carry a signature (`E`) that cannot be verified locally.

## 4.6 API availability and collection limits

| Resource | Result | Handling |
|---|---|---|
| GraphQL repository, commits, PRs, deployments, check contexts | Available | Used for sections 4.1–4.4 |
| REST `actions/runs` | HTTP 403 rate limit | Window CI run counts `UNAVAILABLE`; not estimated |
| REST Dependabot alerts | HTTP 403 "Resource not accessible by integration" | Per-ecosystem detail `UNAVAILABLE`; GitHub App lacks the security-events read permission. A post-cutoff push response at 20:05Z independently reported an elevated number of open Dependabot alerts on the default branch, including critical-severity alerts; exact counts and severity breakdown are withheld from this public report — `LOCAL_EXECUTION` observation of GitHub's own message |
| REST code-scanning alerts | HTTP 403 "Resource not accessible by integration" | `UNAVAILABLE` |
| REST secret-scanning alerts | HTTP 403 rate limit | `UNAVAILABLE` |
| Vercel MCP | Login required; no token in environment | `NOT_CONNECTED`; only GitHub-posted deployment statuses used |
| Releases | None | No release or tag evidence in the window |

## 4.7 Local execution in this window

| Command | Result | Evidence class | Supervisory meaning |
|---|---|---|---|
| `python3 tools/validate_governance_reports.py --json` | `{"status":"passed","validated_report_files":15,"validated_index_files":1,"validated_manifest_files":1,"validated_schema_files":1}` | `LOCAL_EXECUTION` | Repository wrapper-tag and required-anchor validation; this dossier is registered in the validator's report rules, while the 2027-01-01 dossiers are not yet |
| `python3 -m unittest tool_tests.test_validate_governance_reports` | 22 tests OK | `LOCAL_EXECUTION` | Focused validator assurance |
| `python3 -m pytest governance_artifacts -q` | 11 passed in 1.32 s | `LOCAL_EXECUTION` | 7 ML-DSA-65 harness tests (`test_pqc_worm_logger_v2.py`, 1.26 s) plus 4 SARA/ACR routing tests (0.36 s) |
| `git log --format=%G?` over the 13 in-window commits | 4 `E` (signature present, key unavailable locally), 9 `N` | `LOCAL_EXECUTION` | Nine unsigned direct pushes; the four `E` signatures are unverifiable locally and not claimed as valid |
| `grep -rl 8547` over Markdown, Python, TypeScript, JSON, YAML | 8 files | `LOCAL_EXECUTION` | Superseded NIST IR 8547 still cited |
| `grep -rlE "vtpm\|vTPM\|TPM2\|RTEE\|transcript_registry\|TranscriptRegistry\|intervention_proof\|InterventionProof"` over code files | Only dashboard fixture and page files under `gien-supervisory-brief/` and `gien-platform/`; the pattern does not match the filename `tee_tpm_attestation.go`, which is a separate Go stub (see 8.4) | `LOCAL_EXECUTION` | Registry and verifier names exist only as display data or prose; attestation has one non-compiling stub |
| `grep -rlE "^kind: (Deployment\|StatefulSet\|DaemonSet\|Application\|Kustomization)"` over YAML | No matches | `LOCAL_EXECUTION` | No Kubernetes or GitOps workload manifests |
| `grep -rn "merkle" api/src/server.ts` | Single hardcoded literal `merkleRoot: '0xa3f6c81d…'` at line 36 | `LOCAL_EXECUTION` | Fixture literal, not a Merkle implementation |

## 4.8 Required evidence package for the next window

The next run should attach authenticated CI run IDs and counts for the window, the Vercel Production build log and project settings for the failing deployments, artifact digests, signed evidence envelopes, Object Lock configuration and readback receipts, key custody and rotation records, independent verifier output, hardware attestation quotes, OSCAL source snapshots with a completed `oscal-diff` run, OPA decision logs, RSI claim manifests, and human approval records. Each item must carry source, revision, UTC timestamp, freshness, schema version, signer identity, verification result and retention policy.

# 5. Systemic-risk telemetry indices and GIEN index analysis

Real systemic-risk metrics are **not computed**. No production telemetry, model-drift feed, proof-liveness feed, attestation feed or ledger feed exists in the evidence boundary. Every number in this section is **[SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]**, non-forecast, uncalibrated and non-probabilistic, and must not be used for regulatory capital, safety, release or supervisory decisions.

## 5.1 Three coexisting simulated series

The repository carries three unconnected synthetic series that use different scales, different definitions and the same index names. None is a measurement, and they must not be averaged, compared or plotted on one axis.

| Series | Where it lives | Scale and example values | Status |
|---|---|---|---|
| A. Repository assurance display proxy | Section 5.2 of this dossier, carried forward verbatim from the 2027-01-01 daily close | 0–100; `SRI-RepoDemo` 70.8, `S_sys` 70.8, `G-SRI` 68.4, `C-SRI` 73.2, `CGR-I` 66.5, `CCR-I` 74.1, `G-SRI-VII` 69.7, `A-SRI` 64.8, `P-SRI` 76.0, `p(doom)` 0.071, `p(doom)_kernel` 0.052 | `SIMULATION_ONLY` |
| B. Daily fixture | `GIEN_Daily_Dossier_2027-01-01.md` (GIEN-DOSSIER-2027-001) | 0–1 and counts; `S_sys` 0.132, `G-SRI` 21.5, `C-SRI` 11.9, `G-SRI-VII` 24.1, `A-SRI` 15.1, `P-SRI` 10.4, `CGR-I` 14.9, `CCR-I` 13.5, `p(doom)` 0.05%, `p(doom)_kernel` 0.05%, `Δ_drift` 0.0σ, `Δ_OSCAL` 0, domains GREEN 79th, TEE 52/52 at 99.7%, ledger root `0xfdbcf098…` | `SIMULATION_ONLY` |
| C. Deterministic risk model | `scripts/eu_dossier_risk_model.py` over `FIXTURE_365` | 0–20 weighted composite; sub-indices C-SRI 12.0, G-SRI-VII 24.2, A-SRI 15.2, P-SRI 10.5, CGR-I 15.0, CCR-I 13.6, each delta −0.1, equal weights, composite 15.0833, band GREEN (rule: composite < 20.0); headline `S_sys` 0.133, `G-SRI` 21.6, `p(doom)` 0.05%, `Δ_drift` 0.0σ, `Δ_OSCAL` 0 | `SIMULATION_ONLY` |

A supervisor reading series B and series C side by side would see `S_sys` as 0.132 and 0.133, and series A as 70.8 — the same name on three scales. Consolidating on one versioned, labelled methodology is a P1 remediation item (section 11).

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
| `Δ_drift` | NOT COMPUTED | No signed model or data telemetry feed. The fixture value 0.0σ is a placeholder. |
| `Δ_OSCAL` | NOT COMPUTED | No reproducible timestamped normalized snapshot pair; the `oscal-diff` context was SKIPPED on `61ff01d`. |

## 5.3 Formula and inputs behind the display proxy

`SRI-RepoDemo = 100 × (0.15F + 0.20D + 0.30P + 0.20R + 0.15O)`, inputs bounded 0–1: `F = 0.05` (local workflow/run evidence incomplete for the window — not a failure rate), `D = 0.80` (authenticated deployment evidence unavailable — an availability penalty, not an outage measurement; this window adds two failed Production deployments to the rationale), `P = 0.95` (production PQC/WORM not evidenced), `R = 0.75` (RSI plan-only), `O = 0.70` (OSCAL artifacts at 1.1.2 and no normalized diff pair). Result 70.75, displayed 70.8. The inputs were not re-scored in this window: changing them would create a second methodology inside an eleven-hour window without change control. They remain the 2027-01-01 close values.

## 5.4 OSCAL diffs

`Δ_OSCAL` is **NOT COMPUTED** in this window. `scripts/oscal_diff.mjs` requires two reproducible normalized source snapshots with revisions and regime/control sets; none was supplied. The `oscal-diff` CI context on `61ff01d` was SKIPPED, so CI did not compute it either. Catalog files carrying versions `2.4.0` and `2.4.1` are not a semantic OSCAL diff. The fixture's "Δ_OSCAL 0, rev 1165, 18 regimes" is a placeholder; the R4 collection recorded rev 1165 and 18 regimes as real crosswalk state at 16:07Z, but a crosswalk revision number is not a diff result.

## 5.5 Interpretation

The display indicates assurance-priority work, not harm, failure, compliance or future risk. It must be retired or replaced by a governed model only after metric definitions, data lineage, calibration, uncertainty, independent validation and change control are approved. No numeric value in this section is a live measurement.

# 6. Control domains 01–10, GIEN-ZTAI-02, OSCAL and OPA control-status assessment

## 6.1 Simulated domain display

| Domain | Display | Status |
|---|---|---|
| 01 Monetary & Compute Stability | GREEN, 79th consecutive all-GREEN window | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 02 Constitutional Verification | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 03 Zero-Trust Infrastructure | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 04 zkML Assurance | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 05 PQC WORM Ledger | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 06 OSCAL Crosswalk | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 07 Supervisory Digital Twin | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 08 Transcript & Intervention Registry | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 09 Early Warning & Alerts | GREEN, alert GREEN EL-1 | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| 10 Ω-GAR Long-Horizon | GREEN | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |
| GIEN-ZTAI-02 vulnerability remediation | 78th percentile; closed window at 100% | [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] |

The fixture displays all ten domains GREEN. The measured control picture recorded earlier the same day by the R4 collection is the opposite: a Control Effectiveness Index of 20.0% (4.0 of 20 controls; governance 14.3%, DevSecOps 21.4%, cryptography 25.0%). That R4 measurement is a prior-window record and was not re-performed here; it is cited because it is the most recent real assessment in the repository and it contradicts the fixture. The fixture's "signed commits" and "zero drift outside OPA envelope" lines are likewise contradicted by section 4.

## 6.2 Real control-status evidence at `61ff01d`

| Artifact | Observation | Evidence class |
|---|---|---|
| `governance_artifacts/control_library.yaml` | Control library source used by generators | `DESIGN_ONLY` |
| `governance_artifacts/sentinel_governance_index_v6.yaml` | Sentinel Governance Index v6.0, as of 2026-06-27; 24 artifacts SGI-01 to SGI-24; GIES modules GIMM/GIAF/GEE/META; tiers A runnable and verified, B design-level, C declarative, D prose. Examples: SGI-01 KillSwitchAbstract tier A, SGI-02 AdmissionWithAttestation tier A, SGI-03 SentinelContainmentProtocol tier A, SGI-04 SIP v3 tier B and not TLC-gated, SGI-05 MultiJurisdictionOverride tier A | `DESIGN_ONLY` |
| `governance_artifacts/validate_governance_index.py`, `check_evidence_freshness.py` | Index validation and freshness checks | `LOCAL_EXECUTION` when run; not run in this window |
| R4 Control Effectiveness Index | 20.0% (4.0/20) as recorded at 16:07Z | Prior-window `LOCAL_EXECUTION`, not re-performed |
| Control status rule | A local passing test never sets the full hybrid/WORM `cry-02` control to `SATISFIED` | `DESIGN_ONLY` rule, honoured in the 2027-01-01 daily |

## 6.3 OSCAL assessment

- **Current state:** repository OSCAL artifacts carry `"oscal-version": "1.1.2"`. **OSCAL 1.2.3 is a qualified compatibility target and open gap**, not current repository state.
- **Artifacts present:** `catalog_sentinel_v24_env_rte.json`, `catalog_sentinel_v24_excerpt.json`, `sentinel_control_catalog_v1.yaml`, `annex_iv_section_map.yaml`, `dora_framework_map.yaml`, `nist_ai_rmf_map.yaml`, `oscal_conformance.py`, `generate_annex_iv_dossier.py`, `generate_dora_ict_register.py`, `generate_nist_rmf_crosswalk.py`, and a `generated/` directory.
- **SSP and assessment-results:** a search of `governance_artifacts` for `system-security-plan` and `assessment-results` returned no instance. There is therefore no OSCAL SSP to validate and no assessment-results object to which evidence could be mapped; the acceptance gate in section 7.5(8) cannot yet be exercised.
- **Δ_OSCAL:** NOT COMPUTED (section 5.4). The `oscal-diff` CI job is SKIPPED.
- **Conformance check:** `oscal_conformance.py` exists; a passing local conformance check is not an EU conformity assessment.
- **Crosswalk:** `compliance/crosswalk.yaml` at rev 1165 with 18 regimes (R4-recorded); `scripts/crosswalk_snapshot.mjs` imports an undeclared `yaml` package (R4-recorded; the gate installs an unpinned `yaml@2` at runtime, and a clean checkout raises `ERR_MODULE_NOT_FOUND`).

## 6.4 OPA/Rego assessment

Policy modules present under `governance_artifacts/rego/`: `release_gate.rego` with test, `high_impact_credit.rego` with test, `fairness_credit_decision.rego`, `attestation_gate.rego` with test, and `POLICY_REVIEW.md`. Additional OPA material sits under `governance_blueprint/opa/`. These are policy-as-code and testable repository objects. They are not evidence that an institution's live admission, release, emergency-stop or regulator-export path enforced those policies in the window. No OPA binary was executed in this window, no policy bundle digest or decision-log digest exists, and no CI context named OPA is visible in the rollup on `61ff01d`. The next gate should record bundle digest, decision-log digest, input evidence, evaluator version, signer and fail-closed behaviour.

# 7. Post-quantum WORM and Merkle-DAG audit-ledger integrity

## 7.1 Current boundary

- `pqc_worm_logger.py`: local JSON artifact with SHA-384 canonical batch digest and a demo HMAC-SHA-512 placeholder; no Kafka, S3 Object Lock, production PQC signature, Merkle tree, HSM/KMS custody, trusted timestamp or hardware attestation.
- `governance_artifacts/kafka/pqc_worm_logger_v2.py`: in-memory ML-DSA-65 software test harness built on the pure-Python `dilithium-py` library. Its own docstring states the limits: no Kafka, S3 or object-lock connection; retention metadata is descriptive only, included in the signed payload so that local tampering is detectable; no persistent identity, HSM/KMS custody, FIPS 140 module validation, hybrid Ed25519 + ML-DSA signatures, SLH-DSA root anchoring, ML-KEM transport, trusted timestamps or WORM enforcement. `ALG = "ML-DSA-65"` with an explicit note that library or module validation is not asserted; `RETENTION_YEARS = 7`.
- **Executed in this window:** `python3 -m pytest governance_artifacts/kafka/test_pqc_worm_logger_v2.py -q` → 7 passed in 1.26 s. Test names: `test_alg_is_ml_dsa_65`, `test_chain_verifies_clean_in_memory_only`, `test_retention_metadata_is_descriptive_not_cloud_enforced`, `test_retention_metadata_tampering_is_detected`, `test_tamper_entry_detected`, `test_chain_reorder_detected`, `test_signature_forgery_detected`. The CI context `runnable-assurance` also passed on `61ff01d` at 19:16:49Z.
- **Companion repository inconsistency (R4-recorded, not re-verified here):** eight `mldsa87_<digest>` label-only signature sites exist in `OneFineStarstuff/Omni-Sentinel-App`, including `ci/eu_ai_dora_trust_gate.py:68`, where a same-named `pqc_worm_logger.py` asserts S3 Object Lock COMPLIANCE 10Y, in contrast to the honest simulation boundary here.

## 7.2 FIPS 203/204/205 mapping

| Primitive | Role | Repository status | Evidence class |
|---|---|---|---|
| ML-KEM (FIPS 203) | Key encapsulation and key establishment | **Not implemented.** Prior search for `kyber_py`, `oqs`, `liboqs`, `pqcrypto`, `ML_KEM_` returned nothing; unchanged on `61ff01d`. | `UNAVAILABLE` |
| ML-DSA (FIPS 204) | Digital signatures | **Local harness only:** ML-DSA-65 through `dilithium-py`, in-memory, 7 tests passing. No ML-DSA-87 implementation; the `mldsa87_` label sites in the companion repository are labels, not implementations. | `LOCAL_EXECUTION` (harness), `DESIGN_ONLY` |
| SLH-DSA (FIPS 205) | Stateless hash-based signatures, root anchoring | **Not implemented.** No `slhdsa` module or reference. The simulated fixture's "SLH-DSA backstop" and "Falcon-1024" have no code. | `UNAVAILABLE` |
| Hybrid Ed25519 + ML-DSA | Transitional dual signature | Named as out of scope in the harness docstring. Under the NIST schedule of 2026-12-30, Ed25519 is deprecated now and standalone use is disallowed after 2027-12-31 except legacy verification. NIST permits a disallowed-generation algorithm to remain one component of a dual signature when the other component is approved (ML-DSA), so the hybrid is allowed; excluding Ed25519 from new designs is a conservative choice here, not a NIST prohibition. | `DESIGN_ONLY` |
| Merkle-DAG ledger | Tamper-evident audit chain | **No implementation.** `api/src/server.ts:36` holds a hardcoded fixture literal `merkleRoot: '0xa3f6c81d…'`; `artifacts/templates/governance-verify-cli.py` mentions Merkle and Ed25519 as a template. The fixture root `0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953`, chained to `0x3a91f7c2d05e8b46a17d3c9fe82b4560d71a3e8c9f42b706d5e81a3c2f94b617`, is [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]. | `UNAVAILABLE` / `SIMULATION_ONLY` |
| WORM storage | Object Lock, Kafka delivery, legal hold, readback | **Not implemented.** No Kafka client, no S3 Object Lock configuration, no readback receipt, no HSM/KMS custody. | `UNAVAILABLE` |

## 7.3 Design implications of the NIST acceleration

The 2026-12-30 schedule shortens the runway and changes the target architecture. The estate's design notes still describe a hybrid Ed25519 + ML-DSA envelope and an SLH-DSA root anchor as future work. Three corrections follow: the hybrid signature profile should be re-specified without Ed25519 as a long-lived component (a conservative choice; NIST's dual-signature exception would still allow Ed25519 + ML-DSA), for example ML-DSA primary with SLH-DSA backstop or a different approved pairing; ML-KEM must be added for envelope transport and key establishment because finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are already disallowed; and a cryptographic bill of materials with key, certificate and protocol inventory is now the precondition for any credible migration schedule, because the EU roadmap's end-2026 start-of-transition date, which is policy guidance for Member States, passed on 2026-12-31 without one.

## 7.4 Required acceptance gates

1. Prove the exact signature envelope and algorithm roles with cross-language test vectors, and show that no deprecated curve or algorithm is required for new signatures after 2027-12-31.
2. Demonstrate HSM/KMS key generation, identity binding, rotation, revocation, access policy and four-eyes approval.
3. Demonstrate Kafka delivery, S3 Object Lock compliance mode, versioning, retention, legal hold, deny-delete, read-after-write and provider receipt.
4. Demonstrate deterministic Merkle construction, inclusion proofs, root signing, external anchoring and independent verification.
5. Demonstrate trusted time and clock-failure behaviour.
6. Demonstrate downgrade and rollback resistance, including resistance to an attacker forcing the verifier onto a deprecated algorithm.
7. Have an independent reviewer reproduce verification from a clean environment.
8. Map each result to an OSCAL assessment-results object without upgrading design-only or local-only evidence to production status; this requires creating the assessment-results object first (section 6.3).

# 8. Control-plane assurance assessments

This section covers the remaining focus areas in one place: RSI, StaR-MoE routing, the zk proof pipeline, RTEE/TEE/TPM attestation, Kubernetes/GitOps posture, Autonomous Supervisory Agent drift and Supervisory Digital Twin Panels, CFE-1.0/SGR-028/TLA+, the Transcript Registry and Intervention Proof Verifier, zk voting, treaty audit readiness, and long-horizon architecture. Each subsection states the simulated display first, then the real evidence, then the coherence finding.

## 8.1 RSI assurance

The [FICTIONAL] RSI package remains draft and plan-only:

| Layer | Current status |
|---|---|
| Claim classes | A1 self-attestation, A2 automated test evidence, A3 independent assurance are specified. |
| Readiness | E0–E4 levels are specified; no evidence supports a production readiness upgrade. |
| Lifecycle rules | R1–R7 and R9 are implemented by `scripts/rsi_claim_lifecycle.py`; R8 refresh ownership and R10 revocation at source remain process controls. |
| Evidence | Taxonomy, schemas, registry (`scripts/rsi_evidence_registry.py`), experiment plan (`scripts/rsi_experiment_plan.py`), validator (`scripts/validate_rsi_package.py`), `GIEN_RSI_Assurance_Specification_2026-12-29.md` v0.2 DRAFT, and threat model exist; no executed pilot or citable production claim was verified. |
| Release boundary | No autonomous change to execution boundary, security policy, evidence validator, key management, release gate or approval authority; no self-approval. |

Required next evidence is a preregistered experiment, matched budgets, baseline, hypotheses, stopping rules, signed run manifest, independent replication, negative-result recording, containment and rollback evidence, and a named independent reviewer. None exists.

## 8.2 StaR-MoE routing and Mixture-of-Experts stability

Simulated display: the 2027-01-01 fixture gives no MoE-specific routing figures; StaR-MoE appears only in prose. Any routing-entropy, load-ratio or drop-rate value would therefore be an invention and is not shown.

Real code: `governance_artifacts/routing/sara_acr_router.py` with `test_sara_acr_router.py` implements the [FICTIONAL] SARA (Stabilized Adaptive Routing Algorithm) and ACR (Adaptive Capacity Regulation) router for MoE routing stability, backing OSCAL control `rte-01`. Invariants: I1 normalised routing entropy ≥ `ENTROPY_MIN` 0.80; I2 max/mean expert load ratio ≤ `LOAD_RATIO_MAX` 1.60; I3 dropped-token fraction ≤ `DROP_MAX` 0.02. It is deterministic, seeded and standard-library only. Executed in this window: 4 tests passed in 0.36 s (`test_baseline_router_collapses`, `test_stabilized_router_satisfies_invariants`, `test_stability_holds_across_seeds`, `test_acr_capacity_bounds_max_load`). Coherence finding: this is a seeded simulation that shows the stabiliser satisfies its invariants on synthetic traffic; there is no production MoE inference service, no real expert-load telemetry, and no "StaR-MoE" implementation under that name.

## 8.3 zk-verified AI controls and proof-pipeline health

Simulated display: zkML pipeline health 99.5%, p99 proving latency 3.4 s, discrimination index 0.954, Stage C day 65 [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real code under `governance_artifacts/zk/`: Circom circuits `src1_concentration_bound.circom`, `src_fair1_reason_code_check.circom`, `gsm_transition/GSM_Transition_Circuit.circom`; Groth16 build artifacts (`pot12` Powers-of-Tau file, `src1_final.zkey`, `verification_key.json`, `proof.json`, `witness_compliant.wtns`); `build/SRC1Verifier.sol`; `gcir_harness.py`; `proof_statement_schema.json`; `run_src1_proof.sh`; `run_relayer_pipeline.sh`. `governance_blueprint/SystemicRiskAggregator.circom` adds a blueprint circuit. No circom compiler or SNARK prover was run in this window, so the artifacts are `DESIGN_ONLY` build outputs of unknown freshness. No STARK, no SnarkPack, no recursion or folding implementation, no trusted-setup ceremony transcript, no deployed verifier address and no on-chain verification log were found. Proof liveness, fairness and performance cannot be measured without a prover service; they are `UNAVAILABLE`.

## 8.4 RTEE, TEE, TPM and vTPM attestation coherence

Simulated display: TEE/TPM/vTPM coherence across 52 RTEE nodes at 52/52 and 99.7% (47th consecutive window ≥ 99.6%), zero transients, vkFM key rotation nominal, gVisor performance within envelope [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: one attestation stub exists at the repository root, `tee_tpm_attestation.go` (added 2026-12-09 in c90d525). It is `package main`, defines `type AttestationProvider struct { PCRValues map[int][]byte }` and `func (ap *AttestationProvider) VerifyPCRMatch(expected map[int][]byte) bool`, which loops over the expected map and compares byte slices against the in-memory `PCRValues` map, returning true when every expected value matches. Its `main` prints one line. It imports `crypto/sha256` without using it, so `go build` fails with "imported and not used: crypto/sha256"; it was not compiled or executed in this window. It reads no TPM quote, no vTPM endorsement, no event log and no signature from a golden baseline: the comparison is against caller-supplied in-memory bytes, so it is a naming and control-flow stub, not a remote-attestation verifier. A code-wide search for `vTPM`, `TPM2`, `RTEE` returns only dashboard fixture and page files under `gien-supervisory-brief/src/` (data modules and pages such as `CryptographicIntegrity.tsx`, `RiskIndices.tsx`) and `gien-platform/src/pages/ZeroTrustAttestation.tsx` and `GovernancePolicySimulator.tsx`, plus the comment in the stub. Design-level artifacts that touch attestation are `governance_artifacts/tla/AdmissionWithAttestation.tla` (SGI-02, tier A) and `governance_artifacts/rego/attestation_gate.rego` with its test. No TPM quote, no vTPM endorsement, no measured boot log, no remote-attestation verifier, no key rotation record. Coherence finding: the console renders 52 attested nodes from fixture data while the evidence boundary contains zero quotes; the only honest label for the attestation claim is `UNAVAILABLE`.

## 8.5 Kubernetes, GitOps and zero-trust deployment posture

Simulated display: GitOps 219/219 reconciled, signed commits, policy gates green, zero drift outside OPA envelope [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS]. The "signed commits" line is contradicted by section 4.1: nine of thirteen in-window commits are unsigned. The "zero drift outside OPA envelope" line is unverified: no OPA evaluation or decision log exists in the window and the `oscal-diff` job is skipped.

Real evidence: no `kind: Deployment`, `StatefulSet`, `DaemonSet`, Argo CD `Application` or `Kustomization` manifest exists in the repository. The only Kubernetes-shaped YAML files are `docs/reports/blueprint_artifacts/T9_K8s_NetworkPolicy_Example.yaml` and `docs/reports/artifacts/gien_2026_09_14/network_policy_example.yaml`, both examples. `governance_blueprint/terraform/` holds infrastructure definitions of unspecified scope. There is no cluster, no GitOps controller, no admission controller, no signed-image policy and no runtime drift telemetry in the evidence boundary. Zero-trust posture is `UNAVAILABLE`. To make this assessable the estate would need committed manifests with default-deny NetworkPolicies, least-privilege RBAC and service accounts, Pod Security Standards, an admission policy layer (OPA Gatekeeper or Kyverno) wired to the existing Rego modules, Sigstore/cosign signing and verification, and SLSA provenance.

## 8.6 Autonomous Supervisory Agent drift and Supervisory Digital Twin Panels

Simulated display: ASA drift +0.01σ, contained; kill-switch heartbeats 5/5, median 1.6 s; Panels 13–15: 1,594 checks, 100% bit-identical replay under `REPLAY-RB-2027-001`, 37th window under the confirmed 3 m 08 s / 3 m 07 s reference mark; DRILL-055 week CLOSED, no DRILL scheduled [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: no ASA runtime, no panel harness, no replay log with that identifier. Related repository tooling is `scripts/determinism_scan.sh`, `scripts/reproducible-build.sh` and the `gien-trust-gates` CI contexts (determinism, reproducible-build), all SUCCESS on `61ff01d`. Live `Δ_drift` is NOT COMPUTED. Coherence finding: the only real determinism evidence is build-level reproducibility in CI; it does not substitute for a panel replay.

## 8.7 CFE-1.0, Protocol SGR-028 and TLA+ formal assurance

Simulated display: TLA+ rev 1223, 93/93 invariants passing (plus one steady-state operating invariant); SGR-028 sealed, SGR-030 completed, SGR-031 verification window closed at 99.6%, SGR-032 scoping opened [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: [FICTIONAL] CFE-1.0 and Protocol SGR-028 are constitutional research constructs. TLA+ specifications exist under `governance_artifacts/tla/`: `KillSwitchAbstract`, `AdmissionWithAttestation`, `MultiJurisdictionOverride`, `SentinelContainmentProtocol`, `containment_invariants`, `sip_v3/SIPv3_Federated_Protocol.tla`; also `SIP_v3_Formal_Specification.tla`, `artifacts/tla/OmniSentinelContainment.tla` and `governance_blueprint/SentinelContainmentProtocol.tla`. The Sentinel Governance Index v6.0 grades SGI-01, SGI-02, SGI-03 and SGI-05 tier A (runnable and verified) and SGI-04 SIP v3 tier B, explicitly not TLC-gated. No TLC model-check run was executed in this window and no TLC output log is attached; the tier A label is a repository self-assessment. "Invariant proofs" is a loose description: these are model-checked specifications, and no TLAPS machine-checked proof exists. The blueprint also carries `OmegaActualTreatyEngine.sol` and `contracts/OmegaActualTreatyEngineHardened.sol`, which are fictional treaty-engine contracts with no deployment evidence.

## 8.8 Transcript Registry, Intervention Proof Verifier, continuous assurance lifecycle, zk voting and treaty audit readiness

Simulated display: Transcript Registry 499 entries; Intervention Proof Verifier 0 open, 4,641 cumulative; continuous assurance traces complete; zero-knowledge voting N-103 closed at 99.6%, N-104 opened 09:15 UTC; college votes 5/5 [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].

Real evidence: no Transcript Registry, Intervention Proof Verifier contract, continuous assurance trace store or zk-voting protocol exists in code. The terms appear only in prose and dashboard fixture data. Treaty audit readiness: **NOT READY**; the fictional treaty framework has no executed instrument, no audit log and no counterparty. The only real continuous-assurance mechanisms in the repository are the CI gates listed in section 4.3 and the governance validators run in section 4.7.

## 8.9 Long-horizon architecture, 2026–2035 and 2035–2100+

The repository carries `governance_blueprint/roadmap_2026_2035.yaml`, `governance_blueprint/civilizational_compute_governance_framework.yaml`, `governance_blueprint/GIES_FORMAL_SPECIFICATION.md` and `docs/reports/GIEN_UNIFIED_SUITE_INDEX_2026_2035.md`. All are [FICTIONAL] research architecture. Recommendations: keep every long-horizon construct segregated from legal obligations and supervisory findings; maintain a horizon-scanning register that records which real instrument (NIST schedule, EU roadmap, AI Act amendment, CRA) each phase claim depends on; and record explicitly that no extrapolation from this repository supports a 2035–2100+ forecast. For 2026–2035, the only real, dated obligations are the EU and NIST timelines in sections 3 and 11.3.

# 9. EU and multi-jurisdictional applicability matrix

| Framework | Verified state in this window | Immediate repository question | Required next action |
|---|---|---|---|
| EU AI Act, Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744 | General application from 2 August 2026; prohibitions from 2 February 2025; GPAI obligations from 2 August 2025; Annex III high-risk Chapter III Section 1–3 obligations from **2 December 2027**; Annex I from **2 August 2028**; Articles 102–110 from 27 July 2026; new Article 5 prohibitions and Article 50(2) legacy marking transition from **2 December 2026**. | Is the actual deployed product an AI system; what are provider and deployer roles, intended purpose and classification? | Produce a legal applicability memo and system inventory against the amended dates before claiming Annex IV relevance. Re-baseline WP-137. |
| DORA, Regulation (EU) 2022/2554 | In force; Article 28(3) register of information on ICT third-party arrangements; register RTS in Delegated Regulation (EU) 2024/2956. | Is a covered financial entity relying on this system or on an ICT third party? | Build an entity-specific ICT register, risk ownership, resilience testing, incident and third-party evidence. |
| NIS2, Directive (EU) 2022/2555 | Measures transposed and applied from 18 October 2024 (R4-recorded); technical requirements in Implementing Regulation (EU) 2024/2690. | Is the operator an in-scope essential or important entity in a covered sector under national transposition? | Confirm entity and jurisdiction with counsel or competent authority; map management, vulnerability handling and incident controls. |
| GDPR, Regulation (EU) 2016/679 | In force. | Does the system process personal data or support solely automated decisions? | Complete data-flow, lawful-basis, minimisation, DPIA screening, access, retention and Article 22 analysis where relevant. |
| Cyber Resilience Act, Regulation (EU) 2024/2847 | Reporting obligations on actively exploited vulnerabilities and severe incidents live since **11 September 2026** (112 days at window close); full application from 11 December 2027; Article 14(2) 24 h early warning, 72 h vulnerability notification, 14-day final report. | Is a product with digital elements placed on the EU market, and is the estate a manufacturer with Article 14 duties? | Publish a CRA Article 14 procedure and run a drill; determine product scope and manufacturer role. |
| Cybersecurity Act, Regulation (EU) 2019/881 | In force; ENISA mandate and certification framework. | Is a relevant certification scheme or assurance level in scope? | Identify product or service category and applicable scheme; do not treat OSCAL as certification. |
| eIDAS 2, Regulation (EU) 2024/1183 | In force (R4-recorded). | Are trust services, wallets or qualified signatures relied on? | Map only if identity or trust-service functions are in scope. |
| EU PQC roadmap | Commission Recommendation of 11 April 2024 and NIS Cooperation Group roadmap of 23 June 2025; Member States to start transition by end 2026 and complete high-risk use cases by end 2030. | Which long-lived or high-risk assets need inventory and migration first? | Inventory algorithms, certificates, protocols, retention horizons and crypto dependencies; define milestones. The end-2026 start milestone was missed. |
| NIST transition schedule (technical, not EU law) | Deprecated now: ECC below 384 bits including P-256 and Ed25519; disallowed now: finite-field DH and MQV with FIPS 186-type parameters; disallowed after 2027-12-31: those ECC curves, legacy verification excepted; deprecated after 2028-12-31: RSA, P-384 and larger; disallowed after 2032-12-31: quantum-vulnerable algorithms. Supersedes IR 8547 and SP 800-131A. | Which repository dependencies, signatures and keys rely on deprecated or soon-disallowed algorithms? | Produce a CBOM; replace IR 8547 citations in the eight files listed in section 3.1; re-specify the hybrid profile. |

## 9.1 Stale planning dates in the repository

`GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md` (WP-137, dated 2026-12-03) maps its gates and rollout to the original AI Act dates: Annex III high-risk live on 2026-08-02 and Annex I on 2027-08-02. Both were moved by Regulation (EU) 2026/1744 to 2027-12-02 and 2028-08-02. The plan's own dates are therefore wrong in both directions: it treats an obligation as already live that is not due until December 2027, and it targets August 2027 for one that is due in August 2028. The plan also predates the NIST acceleration of 2026-12-30. The governing addendum `GIEN_BACKBONE_PLAN_EDITION2.md` (WP-153, Edition 2.0, 2026-12-06, "NORMATIVE PLAN ADDENDUM") states that Edition 2 governs where the two differ, and it still lists 2 August 2027 as the Article 6(1) high-risk product date (line 51) and in its Q1 and Q3 2027 roadmap rows. Re-baselining WP-137 alone would leave the operative plan uncorrected. A dated, versioned correction to both documents is a P0 item in section 11.

# 10. Application quality, dashboard and UX probing questions

## 10.1 Quality signals observed in the window

| Signal | Observation | Evidence class |
|---|---|---|
| Vercel Production | 2 of 2 deployments FAILURE (16:41:23Z, 19:15:18Z); root cause unavailable | `LOCAL_EXECUTION` (status read) / cause `UNAVAILABLE` |
| Vercel Preview | 10 of 10 SUCCESS between 16:34:12Z and 19:44:25Z | `LOCAL_EXECUTION` |
| GitHub Pages | Deploy SUCCESS on `61ff01d` at 19:15:59Z | `LOCAL_EXECUTION` |
| Debricked "Vulnerability analysis" | ACTION_REQUIRED on `61ff01d`, repository-wide broken installation, pre-existing | `LOCAL_EXECUTION` |
| `oscal-diff` | SKIPPED on `61ff01d` | `LOCAL_EXECUTION` |
| Ruleset enforcement | No required checks, zero required approvals, bypass exercised nine times by unsigned direct pushes | `LOCAL_EXECUTION` |
| Alert counts | Post-cutoff GitHub push response at 20:05Z: elevated number of open Dependabot alerts on the default branch, including critical-severity alerts; exact counts withheld from this public report; code-scanning and secret-scanning counts `UNAVAILABLE` (403, rate limit) | `LOCAL_EXECUTION` (GitHub message) / `UNAVAILABLE` |
| Build integrity (R4-recorded, not re-run) | `gien-supervisory-brief` `npm run build` failed on two TypeScript errors in `src/data/scenarioData.ts` (lines 497 and 702); deployed page ships raw `/src/main.tsx` and renders blank; site root title "RAG System — Executive Governance & Status Report"; `sitemap.xml` 404 | Prior-window `LOCAL_EXECUTION` |
| Test suite (R4-recorded, not re-run) | `pip install -r requirements-dev.txt && pytest tests/` → 242 passed, 2 subtests | Prior-window `LOCAL_EXECUTION` |
| Open pull requests | About 85 open at R4, 100 returned by the API in this window, oldest from October 2026; #448, #440, #435, #431 stale or competing | `LOCAL_EXECUTION` |
| Fixture-versus-reality contradictions | Simulated dossier claims signed commits (contradicted: nine of thirteen in-window commits unsigned) and zero drift outside OPA envelope (unverified: no OPA execution evidence and a skipped `oscal-diff` job) | `LOCAL_EXECUTION` |

## 10.2 Probing questions

1. What is the canonical frontend and deployment path, and which environment is authoritative when repository, GitHub Pages, Vercel Preview and Vercel Production disagree? Production fails while Preview succeeds on the same commits — what differs in build command, output directory, root directory and environment?
2. Why is the Vercel Production build log not accessible to the assurance session, and who will attach it to the next dossier?
3. Does the UI show evidence-status precedence explicitly when telemetry, deployment logs, attestations or anchors are stale, missing or failed?
4. Can a regulator export the exact source revision, UTC window, schema version, freshness, manifest, signer and verification result for every displayed value?
5. Are `[FICTIONAL]`, `SIMULATION_ONLY`, `LOCAL_EXECUTION`, `DESIGN_ONLY`, `UNAVAILABLE` and `NOT_CONNECTED` visually and semantically distinct at every drill-down level?
6. Can users mistake `p(doom)` or `S_sys` display-only placeholders for probabilities, forecasts, thresholds, capital metrics or legal findings — especially when three simulated series use the same names on different scales?
7. Does the PQC UX show key identity, algorithm role, rotation, revocation, downgrade status and verifier result rather than only a green signature icon; and does it warn that Ed25519 is deprecated as of 2026-12-30?
8. What happens when S3 Object Lock, Kafka, trusted time, external anchoring, HSM/KMS or TEE attestation is unavailable — does the console display `UNAVAILABLE` or fall back to fixture values?
9. Can an operator distinguish a local ML-DSA-65 software test from a production hybrid PQC/WORM evidence object in one glance?
10. Why does the console display 52 attested RTEE nodes when no attestation quote exists in the repository or evidence boundary?
11. Can the OSCAL diff tool reproduce a semantic `Δ_OSCAL` from two immutable snapshots, and why did the `oscal-diff` context skip on `61ff01d`?
12. Are exports reproducible across browsers and locales, accessible to regulators, and understandable to executives without concealing engineering detail?
13. Does the RSI workflow prevent self-generated claims from being promoted without human authorisation and independent assurance?
14. Which technical bottleneck is highest priority: authenticated evidence ingestion, provider-log access, HSM integration, WORM readback, OSCAL snapshot discipline, or RSI experiment execution?
15. Has the dashboard been tested for responsive layout, keyboard access, screen-reader labelling, colour contrast and regulator-oriented information scent, and does the public site still render rather than ship a raw entry file?

# 11. Prioritized remediation, CI trust backbone and knowledge backbone plan

## 11.1 Gap analysis

The WP-137 plan of 2026-12-03 identified four gaps: (A) no enforced CI trust chain — gates exist but nothing requires them; (B) no evidence envelope — test results, deployments and attestations are not signed, versioned evidence objects; (C) no obligation index — regulatory obligations are not traceable to controls and evidence; (D) no machine-checked conformance — OSCAL artifacts are not validated against a target version with reproducible diffs. The partial window confirms all four and adds four: (E) cryptographic roadmap is stale against the NIST 2026-12-30 schedule and has no inventory; (F) simulated displays contradict measured state; (G) Production deployment is broken while Preview passes; (H) an elevated number of open Dependabot alerts on the default branch, including critical-severity alerts (exact counts withheld from this public report), with no triage evidence and no alert-read permission for the assurance session.

## 11.2 CI trust backbone — gates and code artifacts

| Gate | Mechanism and concrete artifact | Owner | Due | Evidence class now |
|---|---|---|---|---|
| G1 Enforce merge gate | Populate `required_status_checks` on ruleset 3073436 with `run-lint`, Python CI, CodeQL, Governance Artifact Validation, Governance Docs Lint, `runnable-assurance`, `gien-trust-gates` reproducible-build and determinism, `oscal-diff`; set `required_approving_review_count: 1`; remove or time-limit the `always` bypass actor; add a `CODEOWNERS` file covering `.github/workflows/`, `tools/`, `governance_artifacts/`, `scripts/` | Repository admin | 2027-01-16 | Ruleset read `LOCAL_EXECUTION`; not enforced |
| G2 Signed evidence envelope | Adopt one envelope contract from the competing proposals #431, #435, #448 (WP-223 schemas: signed evidence envelope, key lifecycle, signature profile registry); require source, revision, timestamp, freshness, schema version, signer, verification, classification; add a verifier CLI and a gate that rejects unsigned evidence | Security engineering | 2027-01-31 | `DESIGN_ONLY` (PR #448 open, 14 files) |
| G3 OSCAL 1.2.3 and reproducible diff | Upgrade catalogs and crosswalk to OSCAL 1.2.3; create the first SSP and assessment-results objects; fix `scripts/crosswalk_snapshot.mjs` by declaring `yaml` in the lockfile instead of installing unpinned `yaml@2` at runtime; make `oscal-diff` required and never skipped; commit a normalized snapshot pair so `Δ_OSCAL` is computed | Governance engineering | 2027-02-28 | Catalogs `LOCAL_EXECUTION` at 1.1.2; diff not computed |
| G4 Dependency and build integrity | Pin all GitHub Actions by SHA; declare every imported npm package in the lockfile; keep the `gien-platform` lockfile guard (commits `9937c02`, `c4d6f13`); repair the 31 Pull Request Labeler `startup_failure` runs on `pull_request_target`; repair the Vercel Production build path (TypeScript errors in `gien-supervisory-brief/src/data/scenarioData.ts`, output directory, environment declaration) and attach the provider log; resolve or close the Debricked broken installation | Platform | 2027-02-28 | `LOCAL_EXECUTION` (statuses) |
| G5 Crypto inventory and labelling | Produce a CycloneDX CBOM per repository; replace the eight `mldsa87_` label-only signature sites in `OneFineStarstuff/Omni-Sentinel-App`; collapse the duplicate `pqc_worm_logger.py` and rename simulations so they cannot be read as production; replace hardcoded 64-hex signature literals and `fakeSignature()` fixtures; correct the eight IR 8547 citations to the 2026-12-30 schedule; fix the Falcon-512 "FIPS 206" label wherever it survives | Security engineering | 2027-02-28 | `DESIGN_ONLY` / `SIMULATION_ONLY` |
| G6 Post-quantum primitives | Implement ML-KEM (FIPS 203) for envelope transport; ML-DSA (FIPS 204) signatures with a validated module or HSM/KMS; SLH-DSA (FIPS 205) root anchoring; re-specify the hybrid profile without Ed25519 as a long-lived component; add key registry, rotation, revocation, trusted time and WORM readback | Platform and security engineering | 2027-06-30 | `UNAVAILABLE` |
| G7 Knowledge backbone | Build a machine-readable obligation index: regulation → article → obligation → control → evidence → owner → due date, keyed to EUR-Lex ELI URIs with versioned snapshots; link to `compliance/crosswalk.yaml` (rev 1165, 18 regimes); add a stale-date linter that fails when a planning document cites a superseded date or standard; re-baseline WP-137 and its governing WP-153 Edition 2 (`GIEN_BACKBONE_PLAN_EDITION2.md`, which still lists 2 August 2027 as the Article 6(1) date) against Regulation (EU) 2026/1744 and the NIST 2026-12-30 schedule | Compliance lead | 2027-03-31 | `DESIGN_ONLY` |
| G8 Observation integrity | Grant the GitHub App security-events read permission so alert counts stop returning 403; connect the Vercel connector or add a read-only token so deployment logs and Production settings are in the evidence boundary; retire the three simulated series in favour of one versioned methodology; label fixture-driven pages in the UI | Assurance lead | 2027-01-31 | `UNAVAILABLE` / `NOT_CONNECTED` |

## 11.3 Timeline mapping to EU and NIST dates

| Date | Event | Source | Estate action | Status at window close |
|---|---|---|---|---|
| 2026-12-02 | AI Act Article 50(2) synthetic-content marking transition for systems placed before 2 Aug 2026; new Article 5(1)(ba), (bb), (1a), (1b) apply | Reg (EU) 2026/1744 | Assess whether any deployed system is in scope | Passed; no assessment recorded |
| 2026-09-11 | CRA reporting obligations on actively exploited vulnerabilities and severe incidents apply | Reg (EU) 2024/2847 recital 126 | Publish Article 14 procedure and drill | Passed; procedure not found |
| 2026-12-30 | NIST revised transition schedule supersedes IR 8547 and SP 800-131A | NIST CSRC | Re-baseline crypto policy; inventory | Pre-window context (published 2026-12-30, before this window opened) |
| 2026-12-31 | EU PQC start-of-transition date (Member State policy guidance); NIST deprecates ECC below 384 bits including P-256 and Ed25519 | Commission roadmap; NIST | Inventory algorithms and high-risk assets | Passed; no inventory |
| 2027-01-16 | P0 enforce: merge gate, approvals, bypass expiry | This dossier | Ruleset change | Open |
| 2027-01-31 | P1 inventory: evidence envelope adopted, alert and provider access, series consolidation | This dossier | G2, G8 | Open |
| 2027-02-28 | P1 close: OSCAL 1.2.3, SSP, diff, build integrity, CBOM | This dossier | G3, G4, G5 | Open |
| 2027-03-31 | Knowledge backbone obligation index and stale-date linter | This dossier | G7 | Open |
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
| P0 Enforce | 2027-01-02 to 2027-01-16 | Repository admin; compliance lead for the CRA procedure | Required checks populated; one approval required; bypass removed or time-limited; CRA Article 14 procedure published; WP-137 and its governing WP-153 Edition 2 re-baselined |
| P1 Inventory | 2027-01-17 to 2027-02-28 | Security engineering; platform; governance engineering | Evidence envelope adopted; CBOM per repository; OSCAL 1.2.3 with SSP and computed diff; Production build fixed with log attached; label-only signature sites removed |
| P2 Remediate | 2027-03-01 to 2027-06-30 | Platform and security engineering; compliance lead | ML-KEM, ML-DSA, SLH-DSA integrated behind HSM/KMS; WORM readback and trusted time; obligation index and stale-date linter live |
| P3 Certify readiness | 2027-07-01 to 2027-11-15 | Assurance lead with an independent reviewer | Independent reproduction of verification; OSCAL assessment-results populated without upgrading local evidence; readiness certified before the 2027-12-02 Annex III applicability date; HOLD lifted only on independent review |
| P4 Migrate high-risk | 2027-11-16 to 2030-12-31 | CISO with asset owners | Exit gates: (1) by 2027-12-31 ECC below 384 bits including P-256 and Ed25519 out of all new signature generation in high-risk use cases (NIST disallowance); (2) by 2028-12-31 RSA and P-384-and-larger migrated or an approved deprecation plan in place (NIST deprecation); (3) by 2030-12-31 high-risk use cases fully migrated off quantum-vulnerable algorithms (EU roadmap target), ahead of the 2032-12-31 NIST general disallowance |
| P5 Operate and review | 2031 onwards | CISO | Continuous review through the 2032-12-31 NIST disallowance and beyond |

# 12. Reusable daily dossier template

```text
<title>Daily [FICTIONAL] GIEN/Sentinel dossier — YYYY-MM-DD</title>
<abstract>Window, audience, hold/release determination, and evidence boundary. State that all synthetic values are [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS].</abstract>
<content>
1. Executive determination
2. Window and source revision
3. Authenticated production evidence inventory
4. Repository/CI/deployment evidence
5. Telemetry, proof, attestation, and ledger table
6. Simulated display metrics, formula, inputs, and limitations
7. OSCAL/OPA status and reproducible diff
8. PQC/WORM assessment
9. RSI assurance assessment
10. EU applicability matrix
11. Findings, POA&M, and due dates
12. Dashboard checklist and probing questions
13. Rollout plan and next-window evidence request
14. Supervisory submission readiness certificate
15. Transmittal letter
16. Transmission package manifest
</content>
```

# 13. Supervisory submission readiness certificate

**Certificate status: NOT READY / HOLD.** This certificate is a document-control conclusion, not a regulatory approval. The package lacks authenticated production telemetry, deployment and provider logs for the failing Production deployments, cloud WORM receipts, hardware attestation, independent cryptographic verification, an executed RSI assurance result, an OSCAL SSP and assessment-results object, and a computed `Δ_OSCAL`. No regulator should treat this dossier as proof of compliance, certification, production safety or systemic-risk measurement.

# 14. Supervisory transmittal letter

To the reviewing supervisory authority:

This package transmits an intraday, partial-window engineering assessment, document ID GIEN-EU-PQC-RSI-2027-01-02-INTRADAY, covering 2027-01-01T09:00:00Z to approximately 2027-01-01T20:00:00Z for a fictional GIEN/Omni-Sentinel/Sentinel v2.4 research environment. It is not the full 2027-01-02 daily close. It records real EU legal and official technical sources, including Regulation (EU) 2026/1744 as it amends Regulation (EU) 2024/1689, the reporting duties of Regulation (EU) 2024/2847, and the NIST transition schedule of 30 December 2026, but it does not assert that any cited regime applies to the repository owner or that any control is satisfied. Local tests and generated artifacts are identified as such. Missing production evidence is explicitly marked unavailable. Synthetic metrics are labeled [SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS] and must not be used as forecasts, legal conclusions, capital inputs or supervisory decisions. The recommended disposition is HOLD pending authenticated evidence and independent review.

# 15. Transmission package manifest

| Item | Classification | Included |
|---|---|---:|
| This intraday dossier (GIEN-EU-PQC-RSI-2027-01-02-INTRADAY) | `LOCAL_EXECUTION` plus `SIMULATION_ONLY` sections | Yes |
| Official-source URLs and findings (EUR-Lex, NIST CSRC) | `EXTERNAL_AUTHORITATIVE_REFERENCE` | Yes |
| Repository revision `61ff01d` (base of this change) | `LOCAL_EXECUTION` | Yes |
| Validator, unit-test and pytest results from section 4.7 | `LOCAL_EXECUTION` | Yes |
| GitHub commit, PR, check-rollup and deployment ledgers for the window | `LOCAL_EXECUTION` | Yes |
| Vercel Production build log and project settings | `UNAVAILABLE` | No |
| CI workflow-run counts and security alert counts for the window | `UNAVAILABLE` | No |
| Production telemetry | `UNAVAILABLE` | No |
| S3 Object Lock and Kafka receipts | `UNAVAILABLE` | No |
| HSM/KMS records | `UNAVAILABLE` | No |
| TEE/TPM/vTPM quote | `UNAVAILABLE` | No |
| Independent RSI assurance report | `UNAVAILABLE` | No |
| OSCAL 1.1.2 local artifacts | `LOCAL_EXECUTION` | Yes |
| OSCAL SSP and assessment-results objects | Not present | No |
| OSCAL 1.2.3 compatibility evidence | `DESIGN_ONLY` / open gap | No |
| CBOM | Not present | No |

# 16. Phase I sealed-dossier status and long-horizon alignment

**[FICTIONAL] Phase I sealed-dossier status: SIMULATION-ONLY TEMPLATE, NOT SEALED PRODUCTION EVIDENCE.** The 2026–2035 roadmap may be used for staged research and control implementation. References to Phase VI-δ, Phase XI, Ω-GAR, civilizational compute governance, SGR-028, and CFE-1.0 are long-horizon fictional research architecture. They must remain segregated from legal obligations, production claims and supervisory findings. The only real dated obligations that bind this estate's planning are the EU instruments in section 9 and the NIST schedule in section 3.1. No extrapolation from this repository supports a 2035–2100+ forecast.

# 17. Next-window checklist

- [x] Run the governance validator and its unit tests (15 reports passed, this dossier registered; 22 tests OK).
- [x] Run the local assurance tests (`pytest governance_artifacts` — 11 passed: 7 ML-DSA-65 harness, 4 SARA/ACR routing).
- [x] Inspect the ruleset and record the enforcement gap (empty required checks, zero approvals, bypass exercised nine times by unsigned direct pushes).
- [x] Re-verify NIST transition status (2026-12-30 acceleration supersedes IR 8547 and SP 800-131A).
- [x] Re-verify AI Act, Digital Omnibus, CRA and DORA texts on EUR-Lex.
- [ ] Attach the Vercel Production build log and project settings; connect the Vercel connector or provide a read-only token.
- [ ] Populate `required_status_checks`, set one required approval, and remove or time-limit the `always` bypass actor.
- [ ] Grant the GitHub App security-events read permission and record alert counts for the window.
- [ ] Obtain CI workflow-run counts for the window through an authenticated path.
- [ ] Adopt one signed evidence envelope contract and retire competing proposals #431, #435, #448.
- [ ] Produce two immutable normalized OSCAL snapshots and run the diff tool; make `oscal-diff` required.
- [ ] Create the OSCAL SSP and assessment-results objects and upgrade to 1.2.3.
- [ ] Publish the CRA Article 14 procedure and run a drill.
- [ ] Produce a CBOM and replace the eight IR 8547 citations and the eight `mldsa87_` label sites.
- [ ] Re-baseline WP-137 and its governing WP-153 Edition 2 against Regulation (EU) 2026/1744 and the NIST 2026-12-30 schedule.
- [ ] Consolidate the three simulated index series into one versioned, labelled methodology.
- [ ] Execute RSI pilot gates or retain plan-only status.
- [ ] Obtain independent review before changing HOLD status.

</content>
