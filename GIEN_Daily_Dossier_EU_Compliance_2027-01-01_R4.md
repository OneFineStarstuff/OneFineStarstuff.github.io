<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier, 2027-01-01 (daily close)</title>

<abstract>
Daily close for the evaluation window 2026-12-31 16:00 UTC to 2027-01-01 16:00 UTC (GIEN-EU-2027-003). It collects the authoritative EU legal basis with primary-source citations retrieved on 2027-01-01, aggregates 24 hours of repository, CI and deployment telemetry, computes a simulated systemic-risk composite and a real OSCAL crosswalk diff, assesses governance, DevSecOps and cryptographic controls, and records the post-quantum cryptography and RSI assurance position. It supersedes the intraday snapshot GIEN-EU-2027-002 for the close, corrects one factual error carried in earlier revisions, and re-scopes two findings that a single-repository search had wrongly overturned. Headline: the CRA Article 14 vulnerability and incident reporting duty has been live since 11 September 2026, and the estate has neither a cryptographic asset inventory nor a merge gate that can block a failing check.
</abstract>

<content>

# GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier

**Dossier ID:** GIEN-EU-2027-003
**Document:** `GIEN_Daily_Dossier_EU_Compliance_2027-01-01_R4.md`
**Evaluation window:** 2026-12-31 16:00:00 UTC to 2027-01-01 16:00:00 UTC (24 hours, closed)
**Collection time:** 2027-01-01 16:07:00 UTC
**Supersedes:** `GIEN_Daily_Dossier_EU_Compliance_2027-01-01_R3.md` (GIEN-EU-2027-002, intraday snapshot at 15:54 UTC) for the daily close, and `GIEN_Daily_Dossier_EU_Compliance_2027-01-01.md` (Revision 2) for the whole day.
**Repository:** `OneFineStarstuff/OneFineStarstuff.github.io`, branch `main` at `efd859ee`
**Status:** draft for human review. Not a filing. Not legal advice. Not a conformity assessment.

## 0. How to read the evidence labels

| Label | Meaning in this document |
| --- | --- |
| **REAL** | A named source was queried or a named command was run during this window, and the reported value is what it returned. |
| **DERIVED** | Arithmetic or comparison over REAL values. The rule is printed next to the result. |
| **SIMULATED** | Project-defined demonstration values. Not telemetry, not a probability, not a supervisory measure. |
| **ABSENT** | Searched for and not found. The search is stated so the absence can be reproduced. |
| **UNKNOWN** | Not retrieved in this window. The reason is stated. It is not zero, not safe and not passing. |

**The single most important reading rule.** A green band in section 5 is arithmetic over simulated fixtures. It is not evidence that risk is low. The measured control position is section 6, and it is not green.

## 1. Executive result

**1.1 The reporting duty that applies to this estate is already live.** Regulation (EU) 2024/2847 (Cyber Resilience Act) Article 71(2) reads: "This Regulation shall apply from 11 December 2027. However, Article 14 shall apply from 11 September 2026 and Chapter IV (Articles 35 to 51) shall apply from 11 June 2026." **REAL**, EUR-Lex, retrieved 2027-01-01. The active-exploitation reporting duty in Article 14 — a 24-hour early warning, a 72-hour vulnerability notification and a 14-day final report — has therefore been in force for 112 days. The estate has no Article 14 procedure, no published security contact on the deployed site, and no drill record.

**1.2 There is still no merge gate.** The `#First Ruleset` branch ruleset (id 3073436, `enforcement: active`, last updated 2026-12-31 12:09:13 UTC) contains a `required_status_checks` rule with `"required_status_checks": []` and `"strict_required_status_checks_policy": true`, and a `pull_request` rule with `"required_approving_review_count": 0`. **REAL**, GitHub rulesets API. A required-check rule with an empty list cannot block anything, and a pull-request rule with zero required approvals does not require a reviewer. **DERIVED.**

**1.3 The bypass path bypassed two rules in this window, measurably.** Commits `02492838` (2026-01-01 15:59:13 UTC) and `efd859ee` (2027-01-01 16:01:18 UTC) both landed on `main` with a single parent and no merge commit, which the active `pull_request` rule forbids, and both carry `commit.verification.verified: false`, which the active `required_signatures` rule forbids. **REAL**, GitHub commits API. The ruleset also carries `current_user_can_bypass: "never"` for the automation identity, so the bypass belongs to the human owner account. This is the same path this dossier criticises, used to publish this dossier.

**1.4 The estate now has real post-quantum signatures, in one path.** `governance_artifacts/kafka/pqc_worm_logger_v2.py` imports `dilithium_py.ml_dsa.ML_DSA_65` and calls real `keygen()`, `sign()` and `verify()`, and `governance_artifacts/package_distribution_bundle.py` produces a detached ML-DSA-65 signature over `MANIFEST.json`. CI installs `dilithium-py>=1.0` and runs the WORM logger tests. **REAL.** This is a genuine FIPS 204 implementation and it corrects an earlier revision of this dossier.

**1.5 The inventory milestone is missed and nothing replaced it.** Searches for a cryptographic bill of materials return no artefact: `rg --files | rg -i cbom` returns nothing, and `rg -il 'cbom'` returns only Markdown. **ABSENT.** The Commission's post-quantum page, retrieved 2027-01-01, states: "All Member States should start transitioning to PQC by the end of 2026." **REAL.** That date passed yesterday.

**1.6 Deployment is not delivering the governance work.** The two most recent Vercel `Production` deployments, for `02492838` at 15:59:20 UTC and `efd859ee` at 16:01:26 UTC, both report `failure` with "Checks for Deployment have failed". **REAL**, deployments API. The `github-pages` deployments for the same commits succeeded. The live root page still titles itself "RAG System — Executive Governance & Status Report". **REAL**, live probe. Separately, the supervisory brief application cannot be built at all: its `npm run build` runs `tsc --noEmit` first and fails on two pre-existing type errors in `src/data/scenarioData.ts` (lines 497 and 702). **REAL**, reproduced against the unmodified `HEAD` tree. That is why its deployed page ships raw source and renders blank.

**1.7 Measured control effectiveness is 20.0 percent over 20 controls.** **DERIVED** in section 6 from the individual control results. Governance scores 14.3 percent, DevSecOps 21.4 percent and cryptographic controls 25.0 percent; the only controls scoring full marks are a green test suite from a declared manifest and the real ML-DSA-65 signing path.

## 2. Corrections and re-scoping of earlier revisions

Revision 3 (GIEN-EU-2027-002) made three claims about post-quantum labelling. On re-checking, one was wrong and is withdrawn here. Two were right, and are re-scoped rather than repeated, because the first draft of this revision searched only `OneFineStarstuff.github.io` and concluded that observations from `OneFineStarstuff/Omni-Sentinel-App` were fabricated. That conclusion was wrong. It is recorded below rather than deleted, because a correction that is itself mis-scoped is a worse supervisory artefact than the error it replaces.

| # | Earlier claim | What the two repositories actually show | Consequence |
| --- | --- | --- | --- |
| C1 | "Signature fields throughout the estate are constructed as `f"mldsa87_{digest[:48]}"` ... It would not verify under any implementation." | **Claim upheld, scope made explicit.** The construction exists in eight places, all in `OneFineStarstuff/Omni-Sentinel-App`, verified with `grep -rn "mldsa87" --include=*.py`: `ci/eu_ai_dora_trust_gate.py:68`, `g_sri_pqc_monitor.py:60`, `gsri_realtime_alert_system.py:65`, `omni_daily_executive_report.py:405`, `omni_sentinel_alert_module.py:655`, `omni_sentinel_alert_system.py:133`, and `omni_worm_tee_verifier.py:270` and `:298`. The identical search over `OneFineStarstuff.github.io` returns zero hits outside dossier prose. | The defect is real. An earlier draft of this revision searched one repository, found nothing, and called the R3 claim a fabricated example. That accusation is withdrawn: it was the error. A single-repository search cannot settle a claim about a multi-repository estate. |
| C2 | "Signatures are `mldsa87_` plus the first 48 hex characters of a digest. This is a label, not a signature." | **Withdrawn for the Python evidence path, upheld for the UI fixtures.** `governance_artifacts/kafka/pqc_worm_logger_v2.py` in this repository imports `dilithium_py.ml_dsa.ML_DSA_65` and calls real `keygen()` at line 77, `sign()` at line 123 and `verify()` at line 164. That is a genuine FIPS 204 implementation. The simulated surfaces remain: `gien-supervisory-brief/src/data/helpers.ts:35` `fakeSignature()` builds a value from an FNV-style multiply loop rather than a digest, and `webapp/src/data/dossier-2027-001.ts:16` hardcodes a 64-hex value labelled `ML-DSA-87 (FIPS 204)` where a real ML-DSA-87 signature is 4,627 bytes. | R3 was too broad. One real signing path exists, and this revision corrects R3 on that point. |
| C3 | "`pqc_worm_logger.py` printed a successful S3 Object Lock commit with no credentials and no network call." | **Upheld for Omni-Sentinel-App, withdrawn for this repository.** Two different files share the name. This repository's `pqc_worm_logger.py` disclaims S3 and PQC in its docstring (lines 1 to 7) and prints "Local WORM simulation logger, no S3 or PQC integration" at line 116. `OneFineStarstuff/Omni-Sentinel-App`'s `pqc_worm_logger.py` states the opposite in its own docstring, "Commits immutable audit batches to AWS S3 Object Lock in COMPLIANCE mode with NIST FIPS 204 (ML-DSA-87) signatures", and prints `SUCCESS: Batch ... committed to s3://omni-sentinel-pqc-worm-audit. Hash: ... Lock: COMPLIANCE 10Y` at line 202, with no AWS credentials present in the environment and no network call made. | The finding stands for the copy the CI gate actually invokes. An earlier draft of this revision checked this repository's copy and concluded the R3 finding was false; that conclusion is withdrawn. |

**A finding the three-way comparison produced, which neither revision had.** Two modules with the same filename carry opposite integrity claims, and neither points at the other. A reviewer reading `pqc_worm_logger.py` in this repository sees an honest simulation and concludes the estate is candid. A reviewer reading the same filename in `OneFineStarstuff/Omni-Sentinel-App` sees a COMPLIANCE 10Y Object Lock assertion that was never performed. This is more dangerous than either defect alone, because the estate's credibility is now conditional on which copy a supervisor happens to open. Required fix: one canonical implementation, and a distinct filename for any simulation, so that a name cannot carry two contradictory meanings. The eight label-only signature sites in `Omni-Sentinel-App` are additional to the controls scored in section 8 and are tracked in section 11.

**Method note.** Every claim in this revision now carries a path, a command, a repository name and, where relevant, a URL. Where a claim is about the estate rather than this repository, the repository is named in the sentence. Section 15 states what was and was not re-checked.

## 3. Authoritative EU legal and standards basis

All rows retrieved 2027-01-01 from EUR-Lex or the European Commission. Where a date is quoted, it is quoted from the act.

| Instrument | Identifier | Key dates as stated in the act | Relevance to this estate | Status |
| --- | --- | --- | --- | --- |
| Cyber Resilience Act | Regulation (EU) 2024/2847, OJ L, 2024/2847, 20.11.2024, CELEX 32024R2847, ELI `data.europa.eu/eli/reg/2024/2847/oj` | Art. 71(2): "shall apply from 11 December 2027. However, Article 14 shall apply from 11 September 2026 and Chapter IV (Articles 35 to 51) shall apply from 11 June 2026." | Art. 14(2): early warning "within 24 hours", vulnerability notification "within 72 hours", final report "no later than 14 days after a corrective or mitigating measure is available". Art. 14(4)(c): incident final report "within one month". Chapter IV conformity assessment applies from 11 June 2026. | **REAL, live** |
| AI Act, as amended | Regulation (EU) 2024/1689, OJ L, 2024/1689, 12.7.2024, CELEX 32024R1689; consolidated version 27/07/2026 | Original Art. 113 replaced by Digital Omnibus Art. 1(40). Current: Chapter III Sections 1-3 apply from **2 December 2027** for Art. 6(2)/Annex III high-risk systems and from **2 August 2028** for Art. 6(1)/Annex I; Articles 102-110 from 27 July 2026. | The systemic-risk presumption for general-purpose AI models remains 10^25 FLOP of cumulative training compute (Art. 51). | **REAL, amended** |
| Digital Omnibus on AI | Regulation (EU) 2026/1744 of 8 July 2026, OJ L, 2026/1744, 24.7.2026, CELEX 32026R1744 | Art. 4: entry into force "on the third day following that of its publication". Amends Art. 113 of the AI Act as above. | The single authority for the high-risk dates above. Earlier revisions of this dossier cited the Omnibus from a crosswalk entry without opening it; it has now been opened. | **REAL** |
| DORA | Regulation (EU) 2022/2554, OJ L 333, 27.12.2022, CELEX 32022R2554 | Art. 64: "It shall apply from 17 January 2025." | Art. 5-16 ICT risk management, Art. 9 protection and prevention, Art. 12 logging and backup, Art. 25 testing, Art. 28-30 third-party risk and the register of information. | **REAL, in force** |
| DORA register RTS | Commission Delegated Regulation (EU) 2024/2956 | In force. | The register must resolve contracts, providers and critical functions to the same identifiers. | **REAL** |
| NIS2 | Directive (EU) 2022/2555, OJ L 333, 27.12.2022, p. 80, CELEX 32022L2555 | Art. 41(1): "By 17 October 2024, Member States shall adopt and publish the measures necessary to comply with this Directive … They shall apply those measures from 18 October 2024." | Art. 21(2) risk-management measures, Art. 23 incident reporting, Art. 20 governance accountability. | **REAL** |
| NIS2 technical requirements | Commission Implementing Regulation (EU) 2024/2690, OJ L, 2024/2690, 18.10.2024, CELEX 32024R2690 | Legal basis: "Articles 21(5), first subparagraph and 23(11), second subparagraph". Art. 16: entry into force on the twentieth day following publication. | Technical and methodological requirements for Art. 21(2), including cryptographic policy and supply-chain security. | **REAL, in force** |
| eIDAS 2 | Regulation (EU) 2024/1183, OJ L, 2024/1183, 30.4.2024, CELEX 32024R1183 | Art. 5a(1): each Member State shall provide at least one European Digital Identity Wallet "within 24 months of the date of entry into force of the implementing acts referred to in paragraph 23". Art. 5a(23): implementing acts on reference standards "By 21 November 2024". | Qualified signatures, seals, timestamps and archives: the assurance baseline for evidence presented as legally durable. | **REAL** |
| EU PQC roadmap | Commission Recommendation of 11 April 2024; NIS Cooperation Group Coordinated Implementation Roadmap, published 23 June 2025 | Commission policy page: "All Member States should start transitioning to PQC by the end of 2026. At the same time, the protection of high-risk use cases should be transitioned to PQC as soon as possible, no later than by the end of 2030." | A cryptographic asset inventory and a migration plan are the first deliverable, and the first deadline has passed. | **REAL** |
| ENISA Threat Landscape 2026 | Published 22 September 2026, reporting period January to December 2025 | Current annual threat reference. | Threat-informed risk assessment. | **REAL** |
| OSCAL | Pinned target 1.1.2; upstream 1.2.3 announced August 2026 | Five checked-in OSCAL model documents all declare `"oscal-version": "1.1.2"`. | Deliberate pinned compatibility target with a planned, tested migration. | **REAL** |

**Two corrections to the legal register.**

First, the earlier revision recorded a "remaining systems by 2035" PQC milestone as a roadmap date. The Commission's post-quantum page, retrieved 2027-01-01, states only the end-2026 start and the end-2030 high-risk deadline. **A 2035 milestone is not stated on that page.** It may exist in the roadmap PDF, which was not opened in this window. It is therefore **UNKNOWN** here and must not be presented to a supervisor as a statutory or recommended date until the PDF is read.

Second, the earlier revision recorded that Member States must offer at least one EUDI Wallet by end 2026. Article 5a(1) sets a 24-month trigger from the implementing acts on reference standards, not a calendar date. With those acts dated 21 November 2024 the derivation lands near end 2026, but it is a **DERIVED** date, not a date stated in the act, and it must be presented as such.

**The PQC roadmap is a Commission Recommendation delivered through the NIS Cooperation Group, not a regulation.** It binds Member States politically and sets the expectation supervisors will apply. Citing it as law would overstate it.

## 4. Twenty-four hour telemetry

All values **REAL** unless labelled otherwise. Window 2026-12-31 16:00:00 UTC to 2027-01-01 16:00:00 UTC.

### 4.1 Repository activity

Source: GitHub commits API with `since=2026-12-31T16:00:00Z`, and the repository events API.

| Metric | Value |
| --- | --- |
| Commits landed on `main` | 13, from `d29e852b` at 03:23:06 UTC to `efd859ee` at 16:01:18 UTC |
| Commits landing through a pull request | 11 |
| Commits pushed directly to `main` | 2 (`02492838`, `efd859ee`), both unsigned |
| Events in window | 94 |
| Pull request review comment events | 36 |
| Issue comment events | 30 |
| Pull request review events | 23 |
| Push events | 4 |
| Delete events | 1 |
| Open pull requests | 85, of which 19 drafts |
| Oldest open pull request | `#336`, opened 2026-10-16 15:31:27 UTC (77 days) |

**The backlog is the finding.** 85 open pull requests with 19 drafts, the oldest 77 days old, is a work-in-progress overload and a change-management throughput constraint in DORA Article 6 terms. Three competing post-quantum envelope proposals sit inside it — `#431` (opened 2026-12-29), `#435` (draft, 2026-12-30) and `#448` (2027-01-01) — which is a specification decision problem, not a capacity problem. The pull request count rose from 30 at the 15:54 UTC snapshot to 85 at this close; that rise was not investigated in this window and is **UNKNOWN** in cause.

### 4.2 CI telemetry

Source: GitHub Actions runs API, `created>=2026-12-31T16:00:00Z`, all pages retrieved. 649 runs created; 647 completed at collection time.

| Conclusion | Count | Share of completed |
| --- | --- | --- |
| success | 470 | 72.64 percent |
| action_required | 90 | 13.91 percent |
| failure | 48 | 7.42 percent |
| startup_failure | 31 | 4.79 percent |
| cancelled | 8 | 1.24 percent |
| in progress at collection | 2 | not scored |
| **non-success total** | **177** | **27.36 percent** |

| Trigger | Count |
| --- | --- |
| pull_request | 347 |
| push | 199 |
| dynamic | 72 |
| pull_request_target | 31 |

#### Non-success runs by workflow

| Workflow | Non-success runs | Reading |
| --- | --- | --- |
| Pull Request Labeler | 31 | All `startup_failure`, all on `pull_request_target`. The failure occurs before job creation, so the run log contains no diagnostic. **UNKNOWN cause.** |
| Python CI | 23 | Up from 16 at the 15:54 snapshot. |
| Lint Code Base | 15 | Documentation and code lint, up from 6. |
| gien-trust-gates | 11 | The trust gate itself, up from 4. |
| Runnable Assurance (Sentinel v2.4) | 9 | Up from 8. |
| Sentinel Governance Gates | 8 | — |
| NodeJS with Webpack, Next.js validation, Makefile CI, Jekyll site CI, Governance Artifact Validation, Docker Image CI, Deno, Build and Push Docker Image | 8 each | One non-success per workflow per affected pull request. |
| Dependabot npm_and_yarn | 3 | One grouped update spanning eight workspaces. |

**Activity is compressed into a 13.5-hour band.** The earliest run in the window was created at 02:37:22 UTC and the latest at 16:06:59 UTC. No workflow ran between 16:00 UTC on 2026-12-31 and 02:37 UTC on 2027-01-01. A 24-hour figure of 649 runs is therefore really a 13.5-hour figure. Presenting it as a daily rate would overstate throughput by roughly 78 percent. **DERIVED.**

**Two readings that matter more than the totals.** First, 90 runs at `action_required` are not failures; they are workflows waiting for human approval, and 13.91 percent of the estate's CI capacity sitting in that state is a friction measure. Second, 31 runs died before a job existed and produced no diagnostic; leaving them red trains reviewers to treat red as noise, which is exactly the precondition under which a real failure goes unnoticed.

### 4.3 Deployment telemetry

Source: deployments API for `OneFineStarstuff/OneFineStarstuff.github.io`, with per-deployment statuses.

| Deployment | Environment | Commit | Created (UTC) | Result |
| --- | --- | --- | --- | --- |
| 9007739163 | github-pages | `efd859ee` | 16:02:05 | **success** 16:02:25 |
| 9007729195 | Production | `efd859ee` | 16:01:26 | **failure** — "Checks for Deployment have failed" |
| 9007705828 | github-pages | `02492838` | 15:59:58 | success 16:00:32 |
| 9007698070 | Production | `02492838` | 15:59:20 | **failure** — "Checks for Deployment have failed" |

The `Production` environment is created by `vercel[bot]`; the deployment object reports `"production_environment": false`, so it carries no GitHub environment protection rule. **REAL.** No workflow file in the repository declares a `Production` environment, so nothing in the repository controls that path. **ABSENT** in `.github/workflows/`.

#### Live probes at collection time

| URL | Status | Observation |
| --- | --- | --- |
| `https://onefinestarstuff.github.io/` | 200, 63,514 bytes | Serves, but the document title is "RAG System — Executive Governance & Status Report". The landing page of a governance estate is a RAG status report. |
| `https://onefinestarstuff.github.io/gien-supervisory-brief/` | 200, 502 bytes | Body is an empty `<div id="root">` plus `<script type="module" src="/src/main.tsx">`. A browser cannot execute a bare TSX module, so the page renders blank. This defect was first recorded in the prior revision and is still present. **Cause now identified:** the application's `npm run build` script runs `tsc --noEmit` first and fails on two pre-existing type errors in `src/data/scenarioData.ts`, so no bundle has ever been produced for deployment. |
| `https://onefinestarstuff.github.io/sitemap.xml` | 404 | No index. A reader cannot find the dossier for a given date from the deployed site. |

## 5. Simulated systemic-risk indices

**SIMULATED.** Produced by `scripts/eu_dossier_risk_model.py`, which is deterministic, uses no wall clock and no network, and prints its weights with its result. The sub-index values are transcribed from the sealed `GIEN-DOSSIER-2026-365` fixture, not from telemetry. They have not changed for 365 windows.

| Sub-index | Value | Delta |
| --- | --- | --- |
| C-SRI | 12.0 | -0.1 |
| G-SRI-VII | 24.2 | -0.1 |
| A-SRI | 15.2 | -0.1 |
| P-SRI | 10.5 | -0.1 |
| CGR-I | 15.0 | -0.1 |
| CCR-I | 13.6 | -0.1 |

| Output | Value |
| --- | --- |
| Weighted composite (equal weights, 1/6 each) | **15.0833** |
| Composite delta | **-0.1** |
| Band | GREEN, rule "GREEN if composite < 20.0 (simulated rule)" |
| Headline S_sys | 0.133 |
| Headline G-SRI | 21.6 |
| Headline p(doom) | 0.05 percent |
| Delta drift | 0.0 sigma |
| Delta OSCAL controls | 0 |

Command run and output:

```text
python3 scripts/eu_dossier_risk_model.py \
  --ci-success 470 --ci-action-required 90 --ci-failure 48 \
  --ci-cancelled 8 --ci-startup-failure 31

SIMULATED EU supervisory composite (weighted mean of six fixture sub-indices): 15.0833 (delta -0.1) band GREEN
CI runs in window: 647 success 72.64% action_required 13.91% [source: MEASURED]
```

**Why this section should not be read as reassurance.** Every sub-index moves by exactly -0.1 in every window. A model whose output is a constant is not measuring anything; it is a template with numbers in it. The composite is useful for exactly one purpose: it demonstrates that the reporting pipeline runs end to end. It must never inform a decision, and no supervisor should be shown it without the SIMULATED label attached.

**What would have to change before it could inform a decision.** Each sub-index needs a defined producer, a measurement window, a unit, a threshold version and a freshness SLO; the values must be derived from source-backed observations rather than transcribed; and the delta must be computed from two comparable observations with compatible definitions, showing "unavailable" when they are not comparable.

## 6. Control Effectiveness Index, measured

**DERIVED.** Scoring rule, printed so a reviewer can replace it: each control scores 1.0 when implemented and evidenced by a named artefact in this window, 0.5 when configured or documented but not demonstrably enforced, and 0.0 when absent or contradicted by measurement. The index is the mean over all controls. This revision uses 20 controls, up from 15 in the prior revision, and the stricter rule is the main reason the index reads lower than the 36.7 percent in R3: more controls were added, and several score 0.0 on evidence that was not retrievable rather than on evidence of absence.

### 6.1 Governance controls

| # | Control | Score | Evidence |
| --- | --- | --- | --- |
| 1 | Merge gate blocks on a failing required check | 0.0 | `required_status_checks: []` with `strict_required_status_checks_policy: true`; an empty list blocks nothing. |
| 2 | Human approval required before merge to `main` | 0.0 | `required_approving_review_count: 0`. |
| 3 | Administrative bypass constrained and audited | 0.0 | Two unsigned direct pushes to `main` in the window; `current_user_can_bypass: "never"` for the automation identity, so the bypass is the human owner's. |
| 4 | Commit signing enforced | 0.5 | `required_signatures` rule is active, yet both direct pushes carry `verification.verified: false`. |
| 5 | Code scanning gate on high severity | 0.5 | `code_scanning` rule present with CodeQL at `high_or_higher`. Alert state not retrievable this window: the GitHub App installation does not grant the required permission. **UNKNOWN.** |
| 6 | Dependency advisory remediation tracked to zero | 0.0 | Advisory API not retrievable this window (permission). 85 open pull requests, 19 drafts, oldest 77 days, include dependency work. **UNKNOWN** as a count, **not met** as a throughput. |
| 7 | Secret scanning alerts triaged | 0.0 | Secret scanning API not retrievable this window (permission). **UNKNOWN.** |

Governance subtotal: 1.0 of 7 = **14.3 percent**.

### 6.2 DevSecOps controls

| # | Control | Score | Evidence |
| --- | --- | --- | --- |
| 8 | Test suite green from a declared manifest | 1.0 | `pip install -r requirements-dev.txt && pytest tests/` → **242 passed, 2 subtests passed**. Before this window's fix the same command gave **3 failed, 239 passed** because `psutil` was imported by `omni_sentinel_cli.py:51` and declared in no manifest. |
| 9 | Crosswalk validator runnable from a clean checkout | 0.0 | `node scripts/crosswalk_snapshot.mjs` → `ERR_MODULE_NOT_FOUND: Cannot find package 'yaml'`. `yaml` is installed unpinned at run time inside the trust gate workflow. |
| 10 | Generated runtime evidence kept out of version control | 0.0 | `vardata/` and `var/log/` are tracked and rewritten on each run, so an original evidence record cannot be distinguished from a rewritten one. |
| 11 | Deployment of `main` succeeds | 0.0 | Both `Production` deployments in the window failed. |
| 12 | Production deployment path under repository control | 0.0 | `Production` is created by `vercel[bot]` with `production_environment: false`; no workflow declares it. |
| 13 | Every published page renders | 0.0 | `/gien-supervisory-brief/` returns 200 with an empty root and an unexecutable TSX reference. |
| 14 | Evidence freshness and provenance shown beside data | 0.5 | Dashboard cards carry a source and window line after the prior revision's work; the deployed root page still presents itself as a RAG status report with no evidence-status banner. |

DevSecOps subtotal: 1.5 of 7 = **21.4 percent**.

### 6.3 Cryptographic controls

| # | Control | Score | Evidence |
| --- | --- | --- | --- |
| 15 | Real FIPS 204 signature in an evidence path | 1.0 | `governance_artifacts/kafka/pqc_worm_logger_v2.py:24,77,123,164` uses `dilithium_py.ml_dsa.ML_DSA_65` keygen, sign and verify; `governance_artifacts/package_distribution_bundle.py:442-476` signs `MANIFEST.json`; `governance_artifacts/requirements-assurance.txt:4` declares `dilithium-py>=1.0`; `.github/workflows/runnable-assurance.yml:43` installs it. |
| 16 | Signature labels cannot be mistaken for real signatures | 0.5 | Mixed, and the mix is the problem. In this repository the Python path is honest and the UI paths are not: `gien-supervisory-brief/src/data/helpers.ts:35` builds a value from an FNV-style loop, and `webapp/src/data/dossier-2027-001.ts:16` hardcodes 64 hex characters labelled `ML-DSA-87 (FIPS 204)`. In `OneFineStarstuff/Omni-Sentinel-App` eight Python sites emit `mldsa87_<digest>` into a field named `signature_fips_204`, including `ci/eu_ai_dora_trust_gate.py:68`, which does it inside the CI trust gate itself. |
| 17 | Cryptographic asset inventory (CBOM) | 0.0 | `rg --files \| rg -i cbom` → nothing. **ABSENT.** |
| 18 | Cryptographic policy: algorithm approval, key length, deprecation, exceptions | 0.0 | No such document in `policies/` or `docs/policies/`. The only policy is `docs/supervisory-control-plane/PQC_KEY_MANAGEMENT_POLICY.md`, 25 lines, with no version, owner or approval block. **ABSENT as a control.** |
| 19 | Key inventory, rotation record and custody model | 0.0 | Keys are generated in memory at construction (`pqc_worm_logger_v2.py:77`); no `key_id` registry, rotation log or custody record exists. `egrc/drafts/vkfm-v4-rotation-draft.md` is an inert draft. |
| 20 | Post-quantum algorithm coverage beyond signatures | 0.0 | No ML-KEM or SLH-DSA implementation: `rg -n 'kyber_py\|slhdsa\|ML_KEM_\|import oqs\|pqcrypto\|liboqs' -g '*.py'` → nothing. Key establishment is unprotected. |

Cryptographic subtotal: 1.5 of 6 = **25.0 percent**.

### 6.4 Index

| Domain | Score | Controls |
| --- | --- | --- |
| Governance | 14.3 percent | 7 |
| DevSecOps | 21.4 percent | 7 |
| Cryptographic | 25.0 percent | 6 |
| **Overall** | **20.0 percent** (4.0 of 20) | **20** |

**Two rows are scored on a stricter rule than the one stated, and the difference is disclosed.** Rows 6 and 7 (dependency advisory remediation and secret-scanning triage) score 0.0 because the advisory and secret-scanning APIs were not retrievable with this token in the window, not because the estate was shown to be exposed. The stated rule reserves 0.0 for absent or contradicted, so an unretrieved control is properly NOT EVALUATED. Scoring it 0.0 is the conservative reading and it is flagged rather than hidden: if the permission is granted and both states come back clean, the two rows become 1.0 and the index moves to **30.0 percent (6.0 of 20)**. A supervisor should read 20.0 percent as a floor with two unretrieved controls, not as a measurement of those controls.

**Reading the index.** It is not a certification and not a score a supervisor recognises. It is a reproducible count of how many named controls are actually in place, printed with the evidence for each, so that a reviewer can disagree with an individual row instead of with a summary. The direction of travel matters more than the level: the two controls that moved up in this window are a real FIPS 204 signature path and a declared test manifest.

## 7. OSCAL diff and crosswalk integrity

**REAL.** Snapshots generated from `compliance/crosswalk.yaml` at `HEAD` and at four earlier revisions, then compared with `scripts/oscal_diff.mjs`.

```text
SNAPSHOT next.json rev 1165 regimes 18
--- HEAD~1  -> HEAD: Delta_OSCAL revision: 1165 -> 1165   OSCAL CONTROL SET UNCHANGED   exit=0
--- HEAD~5  -> HEAD: Delta_OSCAL revision: 1165 -> 1165   OSCAL CONTROL SET UNCHANGED   exit=0
--- HEAD~15 -> HEAD: Delta_OSCAL revision: 1165 -> 1165   OSCAL CONTROL SET UNCHANGED   exit=0
--- HEAD~40 -> HEAD: Delta_OSCAL revision: 1165 -> 1165   OSCAL CONTROL SET UNCHANGED   exit=0
```

| Observation | Value |
| --- | --- |
| Crosswalk catalog revision | 1165 → 1165 |
| Regimes | 18 |
| Control drift | none across 40 revisions |
| Delta_OSCAL | 0, consistent with section 5 |
| Checked-in OSCAL model documents | 5, all declaring `"oscal-version": "1.1.2"` |

**An unchanged control set is not the same as a tested control set.** `Delta_OSCAL` of zero means the identifiers did not move. It says nothing about whether any mapped control was exercised, and a supervisor reading "0 control drift" as "controls verified" would be misled. The crosswalk is a navigation and evidence map, not a legal opinion, and it contains fictional constructs (ICGC/GASO, CFE-1.0, Protocol SGR-028) that must stay labelled fictional in every export.

**A reproducibility defect inside the trust gate.** `scripts/crosswalk_snapshot.mjs` imports `yaml`, which is not declared in any manifest. The gate installs it at run time with `npm install --no-save --no-package-lock yaml@2` inside `.github/workflows/gien-trust-gates.yml`. A trust gate that resolves a dependency from the network without a lockfile is not reproducible, and it cannot be run from a clean checkout — verified here, where the command fails with `ERR_MODULE_NOT_FOUND` until `yaml` is installed by hand.

## 8. Control assessment against EU standards

### 8.1 Governance

| Requirement | Instrument | Assessment |
| --- | --- | --- |
| Governance accountability and management-body responsibility | NIS2 Art. 20; DORA Art. 5 | **ABSENT as an artefact.** No named accountable owner for the daily dossier, no management-body approval record, no risk-appetite statement. |
| Documented change-management control | DORA Art. 6 | **NOT MET.** 85 open pull requests, 19 drafts, oldest 77 days; zero required approvals; no required checks. |
| Segregation of duties | DORA Art. 5, NIS2 Art. 20 | **NOT MET.** The same identity authors, approves and bypasses. Both direct pushes in this window are unsigned and bypass the active ruleset. |
| Audit trail of control operation | DORA Art. 12 | **PARTIAL.** GitHub audit data exists and is queryable, but `vardata/` and `var/log/` are tracked and rewritten, so the estate's own evidence records cannot be shown to be original. |
| Incident and vulnerability reporting procedure | CRA Art. 14, live since 11 September 2026 | **ABSENT.** No procedure, no published security contact, no drill record, no template. |
| Supply-chain register of providers and critical functions | DORA Art. 28-30; Implementing Reg (EU) 2024/2690 | **PARTIAL.** Templates exist in this dossier series; no populated register resolves contracts and providers to the same identifiers. |

### 8.2 DevSecOps

| Requirement | Instrument | Assessment |
| --- | --- | --- |
| Vulnerability handling across the product lifecycle | CRA Art. 13, Art. 14; NIS2 Art. 21(2)(e) | **PARTIAL.** Code scanning is configured at `high_or_higher`; advisory and secret-scanning state could not be read this window because the GitHub App installation lacks the permission. Reporting duty is live and unmet. |
| Secure development and test evidence | CRA Annex I; NIS2 Art. 21(2) | **PARTIAL.** 242 tests pass from a declared manifest after this window's fix; the crosswalk validator cannot run from a clean checkout. |
| Supply-chain integrity for build dependencies | NIS2 Implementing Reg (EU) 2024/2690 | **NOT MET.** Unpinned run-time `npm install` inside the trust gate; `dilithium-py` is version-ranged, not hash-pinned. |
| Reproducible build | CRA Annex I(2)(e); DORA Art. 9 | **PARTIAL.** `scripts/reproducible-build.sh` asserts same-run consistency only; same-run consistency is not reproducibility across runs or machines. |
| Deployment verification | DORA Art. 9; NIS2 Art. 21(2)(d) | **NOT MET.** Both `Production` deployments failed; the production path is controlled by an external integration with `production_environment: false`. |
| Accessibility and honest labelling of published pages | Internal control, ISO/IEC 42001 style | **NOT MET.** A published page renders blank because its build script cannot pass its own type check; the site root presents a RAG status report as the governance entry point. |

### 8.3 Cryptographic controls

| Requirement | Instrument | Assessment |
| --- | --- | --- |
| State-of-the-art cryptography and crypto-agility | CRA Annex I(2)(e); NIS2 Art. 21(2)(h) | **PARTIAL.** One real ML-DSA-65 path; no ML-KEM, so key establishment remains classically vulnerable; no agility layer. |
| Cryptographic asset inventory | EU PQC roadmap, start of transition due end 2026 | **ABSENT.** Zero CBOM artefacts. |
| Risk-based migration plan for high-risk systems | EU PQC roadmap, end 2030 | **ABSENT as a plan.** `GIEN_PQC_STANDARDS_ADDENDUM.md` is a strong normative reference with no inventory, owner, scope or schedule. |
| Cryptographic policy: approval, key length, deprecation, exceptions | NIS2 Art. 21(2)(h); Implementing Reg (EU) 2024/2690 | **ABSENT.** |
| Key management, rotation and custody | NIS2 Art. 21(2)(h); eIDAS 2 for durable evidence | **ABSENT.** In-memory keys, no registry, no rotation record, no HSM. |
| Qualified signature or seal for evidence presented as legally durable | eIDAS 2, Reg (EU) 2024/1183 | **ABSENT.** No qualified trust service is used anywhere; the evidence bundle carries no qualified timestamp. |
| Accurate algorithm labelling | Internal control; NIST FIPS 203/204/205 scope | **DEFECT.** `gien-supervisory-brief/src/data/gienData.ts:241` labels Falcon-512 as "NIST FIPS 206". FIPS 206 (FN-DSA) is a draft, not a published standard, and Falcon is not FIPS-approved. |

## 9. PQC posture and the roadmap gap

The estate's documentation on post-quantum cryptography remains better than most regulated entities'. `GIEN_PQC_STANDARDS_ADDENDUM.md` correctly separates FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), correctly warns that Falcon-derived FN-DSA is not among them, and correctly places SP 800-208 with stateful hash-based signatures for constrained use. That document should be preserved.

The gap is that almost none of it is operational, with one genuine exception.

| EU PQC roadmap milestone | Date | Estate state | Verdict |
| --- | --- | --- | --- |
| Governance, ownership and cryptographic asset inventory | end 2026 | No CBOM, no owner, no inventory artefact | **MISSED** |
| Begin transition across the estate | end 2026 | One ML-DSA-65 signature path in Python; no key establishment; no plan, scope or dates | **MISSED** |
| High-risk use cases transitioned | end 2030 | 0 systems in scope, 0 migrated | **NOT STARTED** |

**What is genuinely in place.** `pqc_worm_logger_v2.py` performs real ML-DSA-65 key generation, signing and verification through `dilithium-py`, and its tests run in CI. That is a real FIPS 204 implementation with a real verifier, and it is the single strongest cryptographic control in the estate. It is also narrow: it signs an evidence payload. It does not protect a session, a transport, a manifest signature chain or a key exchange.

**What is missing that matters most.** There is no ML-KEM anywhere in the tree. Every signature in the world does not help if the channel that carries the evidence is protected by classical key establishment and the ciphertext is harvested today for decryption later. Harvest-now-decrypt-later is the reason the roadmap puts key establishment first, and it is the gap this estate has not started on.

**What a supervisor will actually ask.** Not whether the estate has read FIPS 204. They will ask: which systems hold long-lived confidential data, what algorithm protects each one today, when does each move, and who signs off. The estate can answer the second question for one Python module and none of the others.

**One labelling defect to fix before any supervisor sees the UI.** `gien-supervisory-brief/src/data/gienData.ts:241` presents Falcon-512 as "NIST FIPS 206" and `webapp/src/data/dossier-2027-001.ts:16` presents a 64-hex string as an `ML-DSA-87 (FIPS 204)` signature. The first is a factual misstatement about a standard; the second is a 64-character value where the real signature is 4,627 bytes. Both are corrected in the required-fixes list, and the second cannot be corrected by relabelling alone: the field needs a type that cannot be mistaken for a signature, such as `sim_attestation_tag`.

## 10. RSI assurance posture

`GIEN_RSI_Assurance_Specification_2026-12-29.md` is **version 0.2, DRAFT, not adopted**. It defines three claim classes — A1 self-attestation, A2 automated test evidence, A3 independent assurance — and evidence readiness levels E0 (assertion only) through E4 (E3 plus external assurance). It states its own implementation boundary: rules R1-R7 and R9 are machine-checked, R8 and R10 are process-only, and no production register exists.

`scripts/rsi_claim_lifecycle.py` implements the machine-checked subset (`CLAIM_CLASSES = {"A1","A2","A3"}`, `validate_claim_register`), and it is wired into `validate_rsi_package.py` with 12 tests. That is more enforceability than most assurance frameworks achieve on paper.

**Assessment.** The specification is coherent and honest about being a draft for a fictional programme. Its weakness is unchanged: it governs claims about a capability that does not exist, and no merge gate stops a claim being made. Under AI Act Article 15 and Article 55, a provider of a model with systemic risk must evaluate and mitigate risk and report serious incidents; an assurance specification that is not enforced by a gate provides no mitigation.

**Two specific gaps against the AI Act.**

First, the systemic-risk presumption is 10^25 FLOP of cumulative training compute. No artefact in the estate records cumulative training compute for any system: searches for `flop`, `10^25` and `training_compute` in code return only prose and UI fixtures in `server_current.js`. **ABSENT.** That is a classification gap, not a documentation gap: without it the estate cannot state whether Article 55 applies to it at all.

Second, Article 12 record-keeping for high-risk systems requires automatic logging over the system's lifetime. The RSI specification defines evidence readiness but not a retention period, a log-integrity mechanism or a reconstruction test. The companion PQC WORM profile is designed to supply exactly that; the module that exists is explicitly a local simulation.

**Honest position for a supervisor.** Present the RSI programme as a pre-registration and assurance-design activity with zero operational claims. Any dossier implying an RSI capability exists, or that any assurance level has been achieved, would be a misrepresentation.

## 11. Required fixes and updates on main

### 11.1 Landed in this window, with verification

| Commit | Change | Verification |
| --- | --- | --- |
| this commit | `requirements-dev.txt` and `requirements.txt` now declare `psutil==7.2.2`. `omni_sentinel_cli.py:51` imports `psutil` at module load, and no manifest declared it, so the suite failed from a clean install. `OMNI_SENTINEL_CLI_DOCUMENTATION.md:228` told users to `pip install psutil` by hand, which is the workaround this fix removes. | `pip install -r requirements-dev.txt && pytest tests/` → **242 passed, 2 subtests passed**. Before the change, the same command on an otherwise clean container → **3 failed, 239 passed**, all three `ModuleNotFoundError: No module named 'psutil'`. |
| this commit | `gien-supervisory-brief/src/data/gienData.ts:241` no longer labels Falcon-512 as "NIST FIPS 206"; it is labelled as not FIPS-approved, draft FN-DSA. | `npx vite build` succeeds and the emitted bundle contains "Not FIPS-approved (FN-DSA draft)"; the string "NIST FIPS 206" is absent from the bundle. The application's own `npm run build` still fails, for the separate pre-existing reason in section 11.2. Not visually verified, because this application is not the one served on the preview port (see section 15). |
| this commit | This dossier. | Section 7 OSCAL diff re-run at four revisions; section 6 index reproducible from the printed rule; section 4 telemetry from the named APIs. |

### 11.2 Required and not yet done

Ordered by what unblocks the most. Each is small enough to be a single pull request.

| Priority | Fix | Why it is required | Owner |
| --- | --- | --- | --- |
| P0 | Populate `required_status_checks` in ruleset 3073436 with the checks that must pass: `gien-trust-gates`, `Sentinel Governance Gates`, `Python CI`, `Lint Code Base` | An empty required-check list means the estate has no merge gate. Every other control depends on this one. | Repo admin |
| P0 | Set `required_approving_review_count` to 1 and add a bypass actor allowlist with an expiry | Zero required approvals plus an owner bypass is self-approval. | Repo admin |
| P0 | Publish a CRA Article 14 procedure with a named contact and drill it once | The duty has applied since 11 September 2026. Non-compliance is current, not future. | Compliance lead |
| P0 | Delete the 31 `startup_failure` labeler runs by fixing or removing the workflow | 31 diagnostic-free failures per day train reviewers to ignore red. | Platform |
| P0 | Collapse the two same-named `pqc_worm_logger.py` modules into one, and give every simulation a filename that cannot be read as production | The `OneFineStarstuff.github.io` copy disclaims S3 and PQC; the `OneFineStarstuff/Omni-Sentinel-App` copy asserts a COMPLIANCE 10Y Object Lock commit that was never performed. A supervisor's conclusion currently depends on which copy they open. | Platform |
| P0 | Replace the eight `mldsa87_<digest>` label sites in `Omni-Sentinel-App` with a type named for what they are, starting with `ci/eu_ai_dora_trust_gate.py:68` | The trust gate stamps a label into its own evidence report under the field name `signature_fips_204`, so the gate's own output cannot be distinguished from a signed record. | Security engineering |
| P1 | Publish a cryptographic bill of materials for every active repository, and an owner and date for each | The end-2026 roadmap milestone has passed. | Security engineering |
| P1 | Declare `yaml` in a lockfile and make the crosswalk snapshot runnable from a clean checkout | A trust gate that installs unpinned from the network is not a gate. | Platform |
| P1 | Fix the `Production` deployment path, and declare the environment in a workflow so it is under repository control | Both production deployments failed; the path has `production_environment: false`. | Platform |
| P1 | Repair the two pre-existing TypeScript errors in `gien-supervisory-brief/src/data/scenarioData.ts` (lines 497 and 702), then publish the app as a built bundle rather than a raw source `index.html` | `npm run build` runs `tsc --noEmit` first and fails, so no bundle can be produced; that is why the deployed page ships `/src/main.tsx` and renders blank. Verified pre-existing: the unmodified `HEAD` tree fails with the identical two errors, and `npx vite build` alone succeeds. | Frontend |
| P1 | Approve the security-event read permission for the GitHub App installation at `https://github.com/settings/installations/187757346/permissions/update` | Without it, advisory, secret-scanning and code-scanning state is UNKNOWN to this dossier. | Repo admin |
| P2 | Replace `fakeSignature()` and the hardcoded 64-hex "ML-DSA-87" fixture values with a type named for what they are | A supervisor will read them as signatures. | Frontend |
| P2 | Approve a cryptographic policy: algorithm allowlist, minimum key length, deprecation schedule, exception register | NIS2 Art. 21(2)(h) and Implementing Reg (EU) 2024/2690 require a cryptographic policy. | Security engineering |
| P2 | Add ML-KEM (FIPS 203) to at least one transport and record the hybrid result | Signatures alone do not address harvest-now-decrypt-later. | Security engineering |
| P2 | Record cumulative training compute per model, against the 10^25 FLOP presumption | Without it the AI Act Article 55 classification cannot be made. | Model owner |
| P3 | Remove `vardata/` and `var/log/` from version control and write runtime evidence to storage with a retention rule | A rewritten evidence file is not evidence. | Platform |
| P3 | Publish a `sitemap.xml` and a dated dossier index | The dossier cannot be found from the deployed site. | Frontend |
| P3 | Replace the site root with a governance landing page that carries the simulation banner | The current root is a RAG status report. | Frontend |

## 12. Templates

Fill-in templates, versioned with this dossier. Each carries the fields a supervisor or an auditor will actually ask for; none is a certification.

### T1. CRA Article 14 early warning, 24-hour notification

```text
Manufacturer:            <legal entity, address>
Product with digital elements: <name, version, unique identification>
Actively exploited vulnerability: <CVE / internal ID>  detected at: <UTC>
Early warning submitted at: <UTC, must be <= detection + 24h>
Member State CSIRT(s) notified: <name(s)>  reference: <case ID>
Nature of the vulnerability: <short factual description, no speculation>
Measures taken or planned: <action, owner, date>
Cross-border effect: <yes/no, which Member States>
Contact for follow-up: <role, channel>
Evidence reference: <evidence ID, hash, storage location>
```

Deadlines, quoted from Art. 14(2) and 14(4)(c): early warning within 24 hours; vulnerability notification within 72 hours; final report no later than 14 days after a corrective or mitigating measure is available; for incidents, final report within one month of the incident notification.

### T2. Cryptographic asset inventory entry (CBOM row)

```text
asset_id:                <stable identifier>
system / component:      <service, module, path>
data_classification:     <public | internal | confidential | long-lived-secret>
algorithm:               <ML-KEM-768 | ML-DSA-65 | SLH-DSA-... | RSA-2048 | ECDSA-P256 | ...>
fips_standard:           <FIPS 203 | 204 | 205 | not FIPS-approved (state the draft)>
parameter_set:           <as named in the standard>
implementation:          <library and exact version>
key_id:                  <registry reference>
key_validity:            <from, to>
protocol / usage:        <TLS 1.3 handshake, evidence signature, archive seal, ...>
harvest-now risk:        <yes/no and why>
migration_target:        <algorithm and date>
owner:                   <named role>
reviewed_at:             <UTC date>
evidence_ref:            <path or artefact hash>
```

### T3. PQC migration register row

```text
system:                  <name and version>
risk_class:              <high | medium | low, with the rule used>
current_crypto:          <algorithms in use today>
target_crypto:           <hybrid or pure PQC target>
dependency_blockers:     <library, protocol, vendor, certificate authority>
milestone_start / end:   <dates, against end-2030 for high-risk>
test_evidence:           <interoperability test ID and result>
exception:               <yes/no, rationale, expiry, approver>
```

### T4. DORA register of information entry

```text
contract_reference:      <ID>
provider:                <legal name, LEI, country>
service:                 <ICT service description>
critical_or_important_function supported: <yes/no, which>
data_location:           <country, processing site>
substitutability:        <easy | difficult | not substitutable, with analysis>
exit_plan:               <reference and last test date>
annual_cost:             <amount, currency>
start / end date:        <dates>
```

### T5. RSI assurance claim record

```text
claim_id:                <stable identifier>
claim_class:             <A1 self-attestation | A2 automated test evidence | A3 independent assurance>
readiness_level:         <E0 | E1 | E2 | E3 | E4>
claim:                   <one falsifiable sentence>
subject / version:       <system and version the claim is about>
scope:                   <what is covered, what is excluded>
assertion_criteria:      <what would make the claim true>
evidence_set:            <IDs, hashes, storage references>
procedure:               <ID of the pre-registered procedure>
assumptions / exclusions: <explicit>
creator / reviewer:      <named roles, independence stated>
created_at / expires_at: <UTC dates>
status:                  <draft | active | lapsed | withdrawn>
limitations:             <what this claim does not show>
```

### T6. Statement of limitations, to accompany any dossier

```text
Dossier ID and window:   <ID, start and end UTC>
Sources actually queried: <list, with the query run for each>
Sources not retrieved:   <list, with the reason for each>
What is simulated:       <every simulated figure, named>
What is measured:        <every measured figure, named>
Known defects in this document: <list, or "none known">
Independent review:      <none | reviewer, date, scope>
Legal review:            <none | reviewer, date, scope>
This document is not:    legal advice, a conformity assessment, a certification, or evidence that any production control operates.
```

## 13. Rollout plan

Dates are deliberate. P0 exists because every later phase depends on a gate that can block.

| Phase | Window | Objective | Exit criteria | Owner |
| --- | --- | --- | --- | --- |
| P0 Enforce | 2027-01-02 to 2027-01-16 | Make the existing gates binding | `required_status_checks` populated, 1 required approval, bypass narrowed with an expiry, labeler startup failures at zero, CRA Art. 14 procedure published and drilled once | Repo admin, compliance lead |
| P1 Inventory | 2027-01-16 to 2027-02-28 | Close the missed end-2026 milestone | CBOM per active repository, cryptographic policy approved, crosswalk validator runnable from a clean checkout, production deployment path under repository control, brief app published as a bundle | Security engineering |
| P2 Remediate | 2027-02-28 to 2027-06-30 | CRA and AI Act evidence | SBOM published, advisory and secret-scanning permissions granted and state triaged to zero critical, compute accounting per model, runtime evidence untracked, one hybrid ML-KEM transport recorded, one PQC envelope merged from the three competing proposals | Platform, compliance |
| P3 Certify readiness | 2027-06-30 to 2027-12-10 | Reach the CRA application date in a defensible state | Conformity self-assessment per product, technical documentation per Annex VII, vulnerability handling with a published contact and a drilled 24-hour path, evidence sealed by a qualified trust service | Compliance lead |
| P4 Migrate high-risk | 2027-12-11 to 2030-12-31 | PQC migration of high-risk use cases | Migration register complete, hybrid ML-KEM and ML-DSA deployed on all high-risk systems, interoperability tests recorded, legacy algorithms disabled with a dated exception register | CTO |
| P5 Migrate remainder | 2031-01-01 onward | Full estate | Zero classical-only public-key cryptography outside a documented, dated exception | CTO |

**Two sequencing notes.** P1 comes before P2 because you cannot remediate cryptography you have not inventoried, and that milestone is already late. P3 closes on 10 December 2027, one day before CRA obligations become fully applicable; after 11 December 2027 the estate is non-compliant rather than preparing. The AI Act Annex III high-risk date of 2 December 2027 falls inside P3 and must be tracked in the same gate, not a separate one.

## 14. Probing questions

Written to be uncomfortable on purpose. A question answerable with a document is worth more than one answerable with an opinion.

### 14.1 Application and governance weaknesses

1. If `required_status_checks` is an empty array, what exactly did the phrase "trust gate" refer to for the last 40 commits? Name the mechanism, not the intention.
2. Two unsigned commits bypassed an active ruleset requiring signatures and a pull request, 126 seconds apart. Which control observed that, and what did it do?
3. 85 pull requests are open and 19 are drafts. Name the twelve you would close today and say what stops you.
4. Three competing PQC envelope proposals exist (`#431`, `#435`, `#448`). Who has authority to decide, and why have they not?
5. CRA Article 14 has applied since 11 September 2026. Show the drill record for the 24-hour early warning, or state that there is none.
6. Which single person is legally accountable for the accuracy of this dossier? If the answer is "the programme", the answer is nobody.
7. The prior revision asserted a code pattern that does not exist in the repository, under a REAL label. What review step would have caught that, and is that step in any workflow?
8. How would you detect today that a control had silently stopped running, as opposed to failing?

### 14.2 UX and presentation issues

1. A supervisor opens the site root and lands on a RAG System status report. What is the intended first impression, and how far is the current one from it?
2. `/gien-supervisory-brief/` returns 200 and renders blank because it ships an unexecutable TSX reference. Who verified that page visually, and on what date?
3. A dashboard tile shows a 64-character value labelled `ML-DSA-87 (FIPS 204)`. Would a reader know it is not a signature? If not, is the label doing its job?
4. `sitemap.xml` is 404 and there is no index. How does a reader find the dossier for a given date without the repository?
5. Which single page would you show a supervisor who has four minutes, and does that page exist in a working state right now?
6. The simulation banner is on the static pages. Is it on every page that shows a simulated number, including the dashboard tiles?

### 14.3 Technical bottlenecks

1. The crosswalk snapshot cannot run from a clean checkout because `yaml` is undeclared, and the trust gate installs it unpinned from the network. What else in the trust path is resolved that way?
2. 31 runs died before job creation with no diagnostic. How would you triage a failure that produces no evidence it occurred?
3. The simulated composite moves every sub-index by exactly -0.1 in every window. What would have to change before its output could inform a real decision?
4. `vardata/` and `var/log/` are tracked and rewritten on every run. How do you distinguish an original evidence record from a rewritten one?
5. Both `Production` deployments failed while the Pages deployments succeeded, and `production_environment` is `false`. Which system is actually serving production, and who approved that arrangement?
6. The `psutil` import broke the suite for anyone installing the declared manifest, and the documentation told users to install it by hand. Which other manual install steps are load-bearing in this estate?

## 15. Limitations and non-claims

**What was verified directly in this window.**

- EUR-Lex and European Commission pages were opened on 2027-01-01 for the Cyber Resilience Act, the AI Act as amended, the Digital Omnibus (EU) 2026/1744, DORA, NIS2, Implementing Regulation (EU) 2024/2690, eIDAS 2 and the Commission post-quantum policy page. Article text was read from the acts as served by the Publications Office.
- GitHub APIs were queried for commits, events, open pull requests, workflow runs, deployments and deployment statuses, and the branch ruleset. Live HTTP probes were made against the deployed site.
- The repository's own tooling was executed: the OSCAL crosswalk snapshot and diff at `HEAD` and four earlier revisions, the deterministic risk model with measured CI counts, and the Python test suite from a clean container installing only `requirements-dev.txt`.
- The PQC, RSI and cryptographic inventory in sections 6 and 9 was produced by searching this tree with the patterns stated in each row.

**What was not verified, and why.**

- **Advisory, secret-scanning and code-scanning alert counts.** The GitHub App installation on this repository does not grant the required permission; the API returned an explicit refusal. Every related control is scored **UNKNOWN**, not zero. The permission can be granted at `https://github.com/settings/installations/187757346/permissions/update`.
- **The 31 `startup_failure` runs.** They produce no job log. Cause **UNKNOWN**.
- **The rise in open pull requests from 30 to 85** between the 15:54 snapshot and this close. Not investigated. **UNKNOWN** in cause.
- **The PQC roadmap PDF.** Not opened. The end-2026 and end-2030 dates are verified from the Commission policy page; the 2035 milestone sometimes attributed to this roadmap is **not stated on that page** and is **UNKNOWN** here.
- **The `Production` deployment failure cause.** The deployments API reports only "Checks for Deployment have failed"; no Vercel build log was retrieved. **UNKNOWN**.
- **The `gien-supervisory-brief` label correction.** Not visually verified: that application is not the one served on the preview port in this environment. It was verified by emitting a production bundle with `npx vite build` and confirming the corrected string is present and the old one absent. The application's own `npm run build` cannot be used for that check because it fails on two pre-existing type errors, which were shown to pre-exist by running the identical check against the unmodified `HEAD` tree.
- **Dependabot and advisory coverage.** Reported as unavailable rather than estimated.

**Method disclosure.** Two commits in this window were pushed directly to `main` without a pull request and without a verified signature, while the active ruleset requires both. This dossier was published through that same path. The reader should weigh every fix recorded in section 11.1 accordingly: the content is verified, and it arrived through the exact control failure this document reports.

**Final non-claim.** Nothing in this document is legal advice, a conformity assessment, a certification, or evidence that any production control operates. GIEN, Omni-Sentinel and Sentinel metrics are a fictional governance simulation. The regulations, standards and measurements cited as REAL are real, and are cited for context and for the specific defects named.

</content>
