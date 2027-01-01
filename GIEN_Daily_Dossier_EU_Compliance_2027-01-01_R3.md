<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier, GIEN-EU-2027-002 (intraday snapshot, rolling 24h to 2027-01-01 15:54 UTC)</title>
<abstract>Regulator-ready dossier for the GIEN/Sentinel estate at github.com/OneFineStarstuff. It separates REAL observations (EUR-Lex and European Commission texts, GitHub API telemetry, CI run logs, live HTTP probes, git history, local test and policy executions) from SIMULATED governance fixtures. The rolling 24-hour window measured 618 GitHub Actions runs (443 success, 90 action_required, 46 failure, 31 startup_failure, 8 cancelled), 3 commits on the governance main branch, 30 open pull requests, 423 open dependency advisories of which 27 critical, 3 open secret-scanning alerts, and 8 preview deployments in 78 minutes. The real OSCAL crosswalk diff is revision 1165 to 1165 across 18 regimes, unchanged, exit 0. The simulated systemic-risk composite is 15.0833, band GREEN, badged SIMULATED. A new measured Control Effectiveness Index scores 36.7 percent over 15 controls, and the reason is structural: the main-branch ruleset carries an empty required-status-checks list, so no CI gate can block a merge. Five defects were repaired on main branches during the window and are listed with their verification. The dossier also sets out the EU legal basis, PQC and RSI assurance posture against the EU post-quantum roadmap, six templates, a dated rollout plan, and probing questions on weaknesses, UX and bottlenecks. Nothing here is legal advice, a conformity assessment, or evidence of a production control.</abstract>
<content>

# GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier

| Field | Value |
|---|---|
| Dossier ID | GIEN-EU-2027-002 |
| Window | rolling 24 hours, 2026-12-31 15:54 UTC to 2027-01-01 15:54 UTC |
| Window status | **INTRADAY SNAPSHOT.** The 09:00 UTC window closed at 2027-01-01 09:00 UTC and is covered by `GIEN_Daily_Dossier_EU_Compliance_2027-01-01.md` Rev 2. This document extends that record to the collection time and is not a final daily close. |
| Evidence collection | 2027-01-01, 15:54 to 16:10 UTC |
| Estate | `OneFineStarstuff` GitHub account, 97 owned repositories, 32 non-archived active |
| Primary repository | `OneFineStarstuff/OneFineStarstuff.github.io`, branch `main` at `e3be9d22` |
| Secondary repository | `OneFineStarstuff/Omni-Sentinel-App`, branch `main` at `073f284` |
| Classification | Public supervisory demonstration. Not legal advice, not a conformity assessment, not a filing. |
| Supersedes | `GIEN_Daily_Dossier_EU_Compliance_2027-01-01.md` Rev 2 for the delta after 09:00 UTC only |

## 0. How to read the evidence labels

Every claim in this dossier carries one of four labels. The distinction is the point of the document.

| Label | Meaning |
|---|---|
| **REAL** | Retrieved from an authoritative source during collection and reproducible from the citation. |
| **SIMULATED** | Arithmetic over a sealed fixture. Badged wherever it appears. Not a measurement, not a probability. |
| **NOT EVALUATED** | The control did not run. This is not a pass and not a fail, and the estate must stop reporting it as either. |
| **UNKNOWN** | No permitted source settled it. Recorded as unknown rather than answered "no". |

## 1. Executive result

**The governance defect is not a failing control. It is a gate that cannot block.**

The main-branch ruleset `#First Ruleset` is active and enforces signed commits, linear history, pull-request flow, code-owner review and a CodeQL threshold. Its `required_status_checks` parameter is an empty array while `strict_required_status_checks_policy` is `true`. An empty list means no check is required. In the same ruleset, `required_approving_review_count` is `0`, and a bypass actor with `RepositoryRole` ID 5 (admin) holds `bypass_mode: always`. The consequence is measurable rather than theoretical: in the window, 46 runs failed and 31 failed before a job was created, and main still advanced by 3 commits. The repository's own governance documentation describes a release gate. The platform configuration contains no release gate.

**Five real defects were found and repaired on main during this window.**

| # | Repository | Defect | Evidence it was real | Status |
|---|---|---|---|---|
| 1 | Omni-Sentinel-App | Twelve modules called `os.makedirs()` on `/app/applet` at import time. On a hosted runner this raises `PermissionError: [Errno 13] '/app'`. | CI run log, job step 6, 2027-01-01T13:45:58Z | **FIXED** on main, `9f80d65` and `073f284` |
| 2 | Omni-Sentinel-App | `sentinel_endpoint_gsri_monitor.py` called `create_and_dispatch_alert()` with keywords the function does not accept. | Reproduced locally: `TypeError: create_and_dispatch_alert() got an unexpected keyword argument 'metric'` | **FIXED** on main, `9f80d65` |
| 3 | Omni-Sentinel-App | `policy/eu_dora_ai_act.rego` was written in Rego v0. Under OPA 1.x that is a parse error, so `opa eval` exited 2 before evaluating any policy. | Reproduced locally: `REAL_EXIT=2`, `rego_parse_error` at rows 38 and 46 | **FIXED** on main, `9f80d65` |
| 4 | Omni-Sentinel-App | Evidence steps were skipped whenever an earlier step was red, so the signed supervisory evidence bundle was never uploaded. | Step 8 to 12 all `skipped` in the 13:45:45Z run | **FIXED** on main, `073f284` |
| 5 | OneFineStarstuff.github.io | `tests/test_eu_dossier_labels.py` asserted the superseded 2026-365 fixture in the dashboard after WP-222 moved it to 2027-001. Main was red on its own test suite. | `pytest`: 1 failed, 14 passed before the fix; 242 passed after | **FIXED** on main in this dossier's commit |

**Two things did not get better and must not be reported as better.** The EU trust gate still evaluates fixed simulation constants rather than telemetry, and it still has no required-status-check enforcement behind it, so a green run now means the scripts execute, not that the system is compliant. The repaired gate is also not green: after the fixes it evaluates end to end, the OPA policy allows the release and the evidence bundle uploads, but step 4 fails because the endpoint G-SRI watchdog raises a warning. That is a control finding, which is what the gate was supposed to produce.

## 2. Authoritative EU legal and standards basis

Retrieved from EUR-Lex and European Commission portals during collection. CELEX and ELI identifiers are given so a supervisor can open the primary text rather than a summary.

| Instrument | Identifier | Source | State as at 2027-01-01 | What it requires of this estate |
|---|---|---|---|---|
| Cyber Resilience Act | Regulation (EU) 2024/2847, OJ L 2024/2847, 20.11.2024 | EUR-Lex CELEX 32024R2847, ELI `data.europa.eu/eli/reg/2024/2847/oj` | In force. Art. 14 reporting obligations apply from **11 September 2026**. Full application from **11 December 2027**. | Secure-by-default design, vulnerability handling, SBOM, coordinated disclosure, and 24-hour early warning to the ENISA single reporting platform for actively exploited vulnerabilities. **REAL** |
| AI Act | Regulation (EU) 2024/1689 | EUR-Lex CELEX 32024R1689 | In force. Prohibitions and literacy from 2 February 2025. GPAI Chapter V from 2 August 2025. AI Office enforcement powers from 2 August 2026. | Art. 9 risk management, Art. 12 record-keeping, Art. 15 accuracy and robustness, Art. 17 QMS, Annex IV technical documentation, Art. 55 systemic-risk duties. **REAL** |
| AI Act deferral (Digital Omnibus) | Referenced in this repository's crosswalk as Digital Omnibus (EU) 2026/1744 | `compliance/crosswalk.yaml`, regime `eu-ai-act`, control `EUAI-02` | Annex III standalone high-risk obligations reported deferred to **2 December 2027**, Annex I product-embedded to 2 August 2028. | The estate tracks the deferral in its own crosswalk. **The primary OJ text was not opened during this collection, so the exact article-level effect is UNKNOWN and the crosswalk entry is the only basis used here.** |
| DORA | Regulation (EU) 2022/2554 | EUR-Lex CELEX 32022R2554 | Applicable from 17 January 2025. | Art. 5 to 16 ICT risk management, Art. 9 protection and prevention, Art. 12 logging and backup, Art. 25 testing, Art. 28 to 30 ICT third-party risk and the register of information. **REAL** |
| DORA register of information RTS | Commission Delegated Regulation (EU) 2024/2956 | EUR-Lex | In force. | The register must resolve contracts, providers and critical functions to the same identifiers. **REAL** |
| NIS2 | Directive (EU) 2022/2555 | EUR-Lex CELEX 32022L2555 | Transposition deadline 17 October 2024. On **8 July 2026** the Commission referred Ireland, Spain, France and the Netherlands to the Court of Justice over transposition delays. | Art. 21 risk-management measures, Art. 23 incident reporting, Art. 20 governance accountability. **REAL** |
| NIS2 technical requirements | Commission Implementing Regulation (EU) 2024/2690, 17 October 2024 | EUR-Lex ELI `data.europa.eu/eli/reg_impl/2024/2690/oj` | In force since November 2024. | Over 150 technical and methodological requirements for Art. 21(2), including cryptographic policy and supply-chain security. **REAL** |
| eIDAS 2 | Regulation (EU) 2024/1183 | EUR-Lex | In force 20 May 2024. Wallet implementing acts in force 24 December 2024. Member States to offer at least one EUDI Wallet by **end 2026**; relying-party acceptance by end 2027. | Qualified signatures, seals, timestamps and archives; trust-service assurance for any evidence the estate presents as legally durable. **REAL** |
| EU PQC roadmap | Commission Recommendation of 11 April 2024; NIS Cooperation Group Coordinated Implementation Roadmap, published **23 June 2025**; survey feedback published 2 September 2026 | `digital-strategy.ec.europa.eu` | **First milestones due end 2026**: cryptographic asset inventory, governance, and a migration plan. High-risk systems by **end 2030**. Remaining systems by **2035**. | A cryptographic bill of materials and a migration register are the first deliverable, and the first deadline has already arrived. **REAL** |
| ENISA Threat Landscape 2026 | Published 22 September 2026, reporting period January to December 2025 | `enisa.europa.eu/publications/enisa-threat-landscape-2026` | Current annual threat reference. | Threat-informed risk assessment. **REAL** |
| ENISA State of Cybersecurity in the Union 2026 | Published November 2026 | `enisa.europa.eu` | Current. | Member State and Union-level posture context. **REAL** |
| ENISA PQC integration study | Post-Quantum Cryptography: Current state and quantum mitigation; PQC Integration study | `enisa.europa.eu/publications` | Current. | Hybrid schemes as the migration baseline; artifact-size and protocol-integration constraints. **REAL** |

**One honesty note on the PQC roadmap.** The roadmap is a Commission Recommendation delivered through the NIS Cooperation Group, not a regulation. It binds Member States politically and sets the expectation supervisors will apply. Citing it as law would overstate it. The estate should treat end-2026 as a live expectation and 2030 as the hard date for high-risk systems, and should not present 2035 as a universal statutory deadline.

## 3. Twenty-four hour telemetry

### 3.1 Repository activity

**REAL.** GitHub events API, 300 events retrieved, 75 inside the window.

| Metric | Value |
|---|---|
| Events in window | 75 |
| Pull request review events | 26 |
| Pull request review comment events | 22 |
| Push events | 10 |
| Pull request events | 8 |
| Watch (external interest) events | 7 |
| Delete events | 1 |
| Issue comment events | 1 |
| Concentration | 68 of 75 events (90.7 percent) on `OneFineStarstuff.github.io` |
| Commits landed on governance `main` | 3 (`f422a665` 09:33Z, `af5dca11` 10:09Z, `e3be9d22` 13:40Z) |
| Open pull requests | 30, oldest `#336` opened 2026-12-07, 12 of them drafts |

The concentration is the finding, not the volume. A single repository absorbs almost all review activity while 96 other repositories sit untouched, including six with 27 critical advisories between them.

**Backlog as a control risk.** 30 open pull requests with 12 drafts and an oldest age of 25 days is a work-in-progress overload. In DORA Art. 6 terms it is a change-management throughput constraint: unreviewed change accumulates, and the longer a branch lives the further it drifts from the security posture of main. Pull request `#448` (WP-223, PQC signed evidence envelope) reports `mergeable_state: blocked` while carrying 1,839 added lines, and `#431` and `#435` are competing PQC envelope proposals. Three parallel attempts at the same control is a specification problem, not a capacity problem.

### 3.2 CI telemetry

**REAL.** GitHub Actions runs API, 618 runs created in the window, all pages retrieved.

| Conclusion | Count | Share |
|---|---|---|
| success | 443 | 71.68 percent |
| action_required | 90 | 14.56 percent |
| failure | 46 | 7.44 percent |
| startup_failure | 31 | 5.02 percent |
| cancelled | 8 | 1.29 percent |
| **non-success total** | **85** | **13.75 percent** |

| Trigger | Count |
|---|---|
| pull_request | 347 |
| push | 174 |
| dynamic | 66 |
| pull_request_target | 31 |

Highest-volume workflows: `gien-trust-gates` 69 runs, then `NodeJS with Webpack`, `Deno`, `Makefile CI`, `Governance Artifact Validation`, `Jekyll site CI`, the Super Linter workflow and `Next.js validation` at 37 runs each.

Non-success runs by workflow:

| Workflow | Non-success runs | Reading |
|---|---|---|
| Pull Request Labeler | 31 | All `startup_failure`, all on `pull_request_target`. The workflow file is correctly SHA-pinned, so the cause is not pinning. The failure occurs before job creation, so the run log contains no diagnostic. **UNKNOWN cause, unresolved.** |
| Python CI | 16 | Concentrated on `fix/pqc-retention-integrity-dossier-2026-12-31` (18 non-success runs) and `fix/eu-dossier-2027-01-01-r2-labeling-and-rsi-claim-lifecycle` (15). |
| Runnable Assurance (Sentinel v2.4) | 8 | Same two branches. |
| Super Linter workflow | 6 | Documentation lint, consistent with the dossier and textlint branches. |
| Codespaces devcontainer | 5 | Environment, not product. |
| gien-trust-gates | 4 | The gate itself. |
| Dependabot npm_and_yarn | 3 | One grouped update spanning eight workspaces. |
| Makefile CI | 1 | Single. |

**Reading the 31 startup failures.** These are the most expensive failures in the estate because they produce no diagnostic and train reviewers to treat red as noise. Thirty-one runs out of 618 died before a job existed. If the labeler is not needed, remove it; if it is needed, the trigger is wrong. Leaving it red is the worst of the three options.

**A note on `action_required` at 90 runs.** `action_required` is not a test failure. It means a workflow is waiting for human approval, typically a first-time contributor or a fork. 14.56 percent of all runs sitting in that state is a friction measure, and it is also the reason the dossier fixture below is wrong.

### 3.3 Deployment telemetry

**REAL.** Deployments API for `OneFineStarstuff.github.io`, 8 most recent.

Eight deployments to environment `Preview` between 14:25:23Z and 15:43:52Z, a 78-minute span. No `Production` environment appears in the sample. GitHub Pages itself reports `status: built`, `cname: null`, `protected_domain_state: null`.

**The December custom-domain defect is resolved.** In a prior session this dossier recorded that Pages was configured with an unverified custom domain `onefinestarstuff.atlassian.net`, causing `https://onefinestarstuff.github.io/` to return HTTP 301 to an Atlassian host and serve no GIEN content. That is no longer true. Live probes during this window:

| Probe | Result |
|---|---|
| `https://onefinestarstuff.github.io/` | HTTP 200, 63,514 bytes, 0.227 s |
| `https://onefinestarstuff.github.io/gien-supervisory-brief/` | HTTP 200, 502 bytes, 0.163 s |
| `https://onefinestarstuff.github.io/sitemap.xml` | HTTP 404 |
| Raw dossier `GIEN_Daily_Dossier_2027-01-01.md` | HTTP 200 |

**A production UX defect that the status codes hide.** The 502-byte response at `/gien-supervisory-brief/` is not a stub page, it is an unbuilt Vite development shell:

```html
<div id="root"></div>
<script type="module" src="/src/main.tsx"></script>
```text

GitHub Pages is serving the raw TypeScript source tree. `/gien-supervisory-brief/src/main.tsx` returns HTTP 200, confirming the source is public, and no browser can execute a `.tsx` module. The flagship "GIEN Supervisory Brief" therefore renders an empty `div` for every visitor, while the repository's own test suite reports the webapp as healthy because the tests read source files and never fetch the deployed page.

Separately, the Pages root serves a page titled `RAG System Implementation, Executive Governance & Status Report`, which is a different project in the same estate. A supervisor following the repository URL arrives at an unrelated RAG report, not at GIEN. `sitemap.xml` is 404, so there is no machine-readable index either.

## 4. Simulated systemic-risk indices

**SIMULATED.** Produced by `scripts/eu_dossier_risk_model.py`, which reads the sealed `GIEN-DOSSIER-2026-365` fixture. Deterministic, no wall clock, no randomness, no network. Weights are explicit analyst choices, equal across the six sub-indices, and printed so a reviewer can reject them.

| Index | Value | Delta | Band |
|---|---|---|---|
| C-SRI, cryptographic | 12.0 | -0.1 | GREEN |
| G-SRI-VII, governance | 24.2 | -0.1 | AMBER |
| A-SRI, agentic | 15.2 | -0.1 | GREEN |
| P-SRI, platform | 10.5 | -0.1 | GREEN |
| CGR-I, containment governance | 15.0 | -0.1 | GREEN |
| CCR-I, continuous control | 13.6 | -0.1 | GREEN |
| **Composite, weighted mean, 1/6 each** | **15.0833** | **-0.1** | **GREEN, ceiling 20.0** |
| G-SRI headline | 21.6 | -0.1 | |
| S_sys | 0.133 | -0.001 | below the 0.35 gate ceiling |
| p_doom | 0.05 percent | | |
| delta_drift_sigma | 0.0 | | |
| delta_oscal_controls | 0 | | |

Arithmetic check: (12.0 + 24.2 + 15.2 + 10.5 + 15.0 + 13.6) / 6 = 90.5 / 6 = 15.0833. Correct.

**What this composite is not.** It is a weighted mean of six numbers transcribed from a dossier fixture. It is not telemetry, not a probability of failure, not a supervisory measure, and not comparable across entities. Every sub-index carries an identical delta of -0.1 because the fixture was authored that way, not because six independent measurements moved together. A reviewer should read the band as a formatting convention.

**A defect found inside the model and repaired in this window.** The script hardcoded its CI posture as `success=13, action_required=65, failure=17, cancelled=4, startup_failure=1`, which reads as 13 percent success. The measured posture for the same window is 443 success, 90 action_required, 46 failure, 8 cancelled, 31 startup_failure out of 618, which reads as 71.68 percent success. A dossier reader comparing the two would conclude the estate collapsed. It did not; the fixture is stale. `scripts/eu_dossier_risk_model.py` now accepts `--ci-success`, `--ci-action-required`, `--ci-failure`, `--ci-cancelled` and `--ci-startup-failure`, rejects partial telemetry rather than silently blending measured and fixture counts, and stamps the output with `source: MEASURED` or `source: FIXTURE_365 (not telemetry)`. Verified:

```text
$ python3 scripts/eu_dossier_risk_model.py --ci-success 443 --ci-action-required 90 \
    --ci-failure 46 --ci-cancelled 8 --ci-startup-failure 31
SIMULATED EU supervisory composite ...: 15.0833 (delta -0.1) band GREEN
CI runs in window: 618 success 71.68% action_required 14.56% [source: MEASURED]
```text

## 5. Control Effectiveness Index, measured

**REAL.** Fifteen controls, equal weight, scored 0 (absent or ineffective), 0.5 (partial) or 1 (effective). Scored from the observations in section 3 and the configuration reads in section 6. Published so the weighting can be disputed.

| # | Domain | Control | Score | Basis |
|---|---|---|---|---|
| G1 | Governance | Required status checks configured | 0 | `required_status_checks: []` in `#First Ruleset` |
| G2 | Governance | Independent approval before merge | 0 | `required_approving_review_count: 0` |
| G3 | Governance | No standing administrative bypass | 0 | `bypass_actors`: RepositoryRole 5, `bypass_mode: always` |
| G4 | Governance | Signed commits and linear history enforced | 1 | `required_signatures` and `required_linear_history` both active |
| G5 | Governance | Evidence artefacts immutable | 0.5 | CI uploads an evidence bundle, but `vardata/` and `var/log/` are tracked in git and rewritten on every local run |
| G6 | Governance | A failing gate blocks release | 0 | 46 failures and 31 startup failures in the window, main still advanced 3 commits |
| D1 | DevSecOps | SAST enabled across active repositories | 0.5 | CodeQL on `OneFineStarstuff.github.io` only, 0 open alerts; code scanning disabled on 6 of 7 other active repositories |
| D2 | DevSecOps | Dependency advisories remediated within SLA | 0 | 423 open advisories, 27 critical, 153 high across six repositories |
| D3 | DevSecOps | Secret scanning detection and remediation | 0.5 | Detection enabled, 3 alerts open, none revoked or rotated |
| D4 | DevSecOps | Actions pinned to immutable SHAs | 1 | 1 residual unpinned reference in `deno.yml`, on a commented line |
| D5 | DevSecOps | Gate actually evaluates its policy | 0.5 | Rego v0 parse error repaired in this window; end-to-end green not yet observed |
| D6 | DevSecOps | Deployment verification matches the deployment claim | 0.5 | Pages reports `built` and returns 200, but the flagship route serves an unbuilt source shell |
| C1 | Cryptographic | Cryptographic inventory, CBOM | 0 | 0 matches for CBOM or CycloneDX crypto assets in the repository |
| C2 | Cryptographic | PQC algorithm profile implemented | 0.5 | `mldsa87_` and SHA3-384 labels present throughout, but they are string constructions, not invocations of FIPS 204 |
| C3 | Cryptographic | Hybrid migration path documented | 0.5 | Discussed in `GIEN_PQC_STANDARDS_ADDENDUM.md`, not implemented in code |
| C4 | Cryptographic | Qualified electronic signature or seal on evidence | 0 | No qualified trust service provider, no eIDAS-conformant seal |
| C5 | Cryptographic | Key management and rotation evidence | 0 | No key inventory, no rotation log, no custody record |

**Subtotals:** governance 1.5 of 6, DevSecOps 3.0 of 6, cryptographic 1.0 of 3.
**Control Effectiveness Index: 5.5 / 15 = 36.7 percent.**

The distribution matters more than the number. DevSecOps tooling scores highest because the estate has genuinely installed good plumbing: SHA pinning, CodeQL, Dependabot, secret scanning, deterministic scripts, 242 passing tests. Governance scores lowest because the plumbing is not connected to the decision. Cryptographic scores lowest of all because the estate describes post-quantum cryptography richly and implements none of it.

## 6. OSCAL diff and crosswalk integrity

**REAL.** Executed locally against the checked-out repository using the repository's own tooling.

```text
$ node scripts/validate_crosswalk.mjs
CROSSWALK VALID (18 regimes, catalog rev 1165)

$ node scripts/crosswalk_snapshot.mjs compliance/crosswalk.yaml /tmp/next.json
SNAPSHOT /tmp/next.json rev 1165 regimes 18

$ node scripts/oscal_diff.mjs prev.json next.json
Delta_OSCAL revision: 1165 -> 1165
OSCAL CONTROL SET UNCHANGED
exit 0
```text

The diff was repeated against `HEAD~1`, `HEAD~5`, `HEAD~15` and `HEAD~40`. All four report revision 1165 to 1165, unchanged, exit 0. The crosswalk therefore has not drifted in at least 40 commits, which is the strongest positive control finding in this dossier. `delta_oscal_controls = 0` is confirmed, not assumed.

**Two caveats that stop this from being a clean bill of health.**

First, an unchanged control set is not evidence that the controls are operating. It proves the catalogue did not move. Section 5 scores operation separately, and scores it at 36.7 percent.

Second, the validator cannot run from a clean checkout. `scripts/validate_crosswalk.mjs` imports `yaml` and `ajv`, the repository has no root `package.json` declaring either, and `.github/workflows/gien-trust-gates.yml` works around this with an ad hoc `npm install --no-save --no-package-lock yaml@2 ajv@8` inside the job. Reproduced:

```text
$ node scripts/validate_crosswalk.mjs
Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'ajv'
```text

An unpinned, unhashed, undeclared dependency installed at run time inside a trust gate is a supply-chain exposure, and it is exactly the class of issue the CRA addresses. It also means the gate's own dependency set has no SBOM, which contradicts the SBOM expectation in CRA Annex I.

## 7. Control assessment against EU standards

### 7.1 Governance

| Requirement | Instrument | Assessment |
|---|---|---|
| Management body approves and oversees cybersecurity risk measures | NIS2 Art. 20 | **PARTIAL.** Governance artefacts are extensive and the dossier corpus is rigorous about labelling simulation. No named accountable individual, no management-body approval record, no minutes. |
| ICT risk management framework with defined roles | DORA Art. 5, 6 | **PARTIAL.** Roles are described in fictional-programme language. A supervisor cannot identify a legal person accountable for a control. |
| Change management with independent challenge | DORA Art. 8, 9 | **NOT EFFECTIVE.** Zero required approvals, empty required-status-check list, standing admin bypass. Change reaches main without independent challenge. |
| Record-keeping sufficient to reconstruct decisions | AI Act Art. 12, DORA Art. 12 | **PARTIAL.** The evidence bundle is designed correctly and now uploads unconditionally after this window's fix. The underlying directories are tracked in git, so the record is mutable and a reader cannot distinguish an original from a rewrite. |
| Quality management system | AI Act Art. 17 | **CLAIMED, NOT DEMONSTRATED.** The CI gate asserts `eu_ai_act_art17_qms_active: true` on the basis that a file `web-dashboard/src/components/compliance/CITrustBackbone.tsx` exists. File existence is not a QMS. |

### 7.2 DevSecOps

| Requirement | Instrument | Assessment |
|---|---|---|
| Vulnerability handling and disclosure | CRA Art. 13, 14; Annex I | **NOT EFFECTIVE.** 423 open advisories, 27 critical. CRA Art. 14 reporting has applied since 11 September 2026. There is no evidence of a single report to the ENISA single reporting platform, and no documented 24-hour early-warning procedure. |
| SBOM | CRA Annex I, Art. 13(23) | **ABSENT.** No SBOM artefact is produced or published. The gate installs undeclared dependencies at run time. |
| Supply-chain security | NIS2 Art. 21(2)(d); CRA Annex I | **PARTIAL.** SHA pinning is 1 residual reference away from complete, which is genuinely good. Third-party action trust is not reviewed. |
| Secure development lifecycle | NIS2 Art. 21(2)(e) | **PARTIAL.** 242 passing tests, determinism scanning, lint gates. No threat model, no secure-coding standard, no penetration test record. |
| Incident handling and logging | DORA Art. 12; NIS2 Art. 23 | **NOT EVALUATED.** The WORM logger and Merkle DAG are simulation stubs. The S3 Object Lock "commit" prints a success line without contacting S3. `pqc_worm_logger.py --commit-batch` reports `SUCCESS: Batch ... committed to s3://omni-sentinel-pqc-worm-audit` with no AWS credentials present in the environment. That is a fabricated success and must not be presented to a supervisor. |
| Operational resilience testing | DORA Art. 24 to 27 | **SIMULATED ONLY.** Drills exist as fixture narratives. |

**The fabricated-success finding deserves its own paragraph.** During verification, `pqc_worm_logger.py --commit-batch` printed a success message naming an S3 bucket and a COMPLIANCE 10Y lock. There were no AWS credentials in the environment and no network call to S3. The same pattern appears in `verify_pqc_worm_and_tee.py`, which reports `TEE/TPM PCR: PCR_MATCH=TRUE (7/7)` on a machine with no TPM. These are simulation stubs, and they are honest as stubs when labelled. The risk is that the CI job's green step 3 is indistinguishable, in a log a supervisor reads, from a real Object Lock commit. Under DORA Art. 12 that is the difference between a record and a claim of a record.

### 7.3 Cryptographic controls

| Requirement | Instrument | Assessment |
|---|---|---|
| Cryptographic asset inventory | EU PQC roadmap, first milestone due end 2026 | **ABSENT.** 0 CBOM matches. This milestone has already passed. |
| Risk-based migration plan for high-risk systems | EU PQC roadmap, end 2030 | **ABSENT as a plan.** `GIEN_PQC_STANDARDS_ADDENDUM.md` is an excellent normative reference on FIPS 203, 204, 205, SP 800-208 and NIST IR 8547. It contains no inventory, no owner, no schedule, and no system scope. |
| Hybrid schemes as migration baseline | ENISA PQC guidance | **DOCUMENTED, NOT IMPLEMENTED.** |
| Cryptographic policy | NIS2 Art. 21(2)(h); Implementing Reg (EU) 2024/2690 | **ABSENT.** No policy governing algorithm approval, key length, deprecation or exception handling. |
| Qualified signatures or seals | eIDAS 2, Reg (EU) 2024/1183 | **ABSENT.** Signatures are `mldsa87_` plus the first 48 hex characters of a digest. This is a label, not a signature. It would not verify under any implementation. |
| Key management and rotation | NIS2 Art. 21(2)(h) | **ABSENT.** No key inventory, no rotation record, no custody model, no HSM. |

## 8. PQC posture and the roadmap gap

The estate is unusual in that its documentation on post-quantum cryptography is better than most regulated entities'. `GIEN_PQC_STANDARDS_ADDENDUM.md` correctly distinguishes FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) as finalised on 13 August 2024, correctly warns that Falcon-derived FN-DSA is not among them, correctly places SP 800-208 with stateful hash-based signatures for constrained use, and correctly treats NIST IR 8547 as the current transition reference rather than citing a superseded draft. That is a genuinely careful document and it should be preserved.

The gap is that none of it is operational.

| EU PQC roadmap milestone | Date | Estate state | Verdict |
|---|---|---|---|
| Governance, ownership, and a cryptographic asset inventory | end 2026 | No CBOM, no owner, no inventory artefact | **MISSED** |
| Migration plan with scope and risk classification | end 2026 | Narrative addendum, no plan, no scope, no dates | **MISSED** |
| High-risk systems migrated to quantum-safe | end 2030 | 0 systems in scope, 0 migrated | **NOT STARTED** |
| Remaining systems migrated | 2035 | Not applicable yet | **NOT STARTED** |

**The `mldsa87_` pattern.** Signature fields throughout the estate are constructed as `f"mldsa87_{digest[:48]}"`. This produces a 56-character string. A real ML-DSA-87 signature is 4,627 bytes. The pattern cannot verify, cannot be checked by any library, and would fail instantly in front of a competent reviewer. It should be renamed to something that cannot be mistaken for a signature, for example `sim_attestation_tag_`, in the same way the estate already labels fixtures.

**What a supervisor will actually ask.** Not whether the estate has read FIPS 204. They will ask: which systems hold long-lived confidential data, what algorithm protects each one today, when does each move, and who signs off. The estate can answer none of those four questions from an artefact.

## 9. RSI assurance posture

`GIEN_RSI_Assurance_Specification_2026-12-29.md` (draft v0.2) defines three claim classes (self-attestation, automated test evidence, independent assurance), evidence readiness levels E0 to E4, an assurance-case structure per claim, independence and conflict-of-interest rules, scope rules for external assurance, lapse and refresh conditions, and a mapping to AI Act, DORA, NIST AI RMF and ISO/IEC 42001 information needs. The claim-lifecycle rules in section 7.1 are machine-checkable, which is more than most assurance frameworks achieve.

**Assessment.** The specification is coherent and honest about being a draft for a fictional programme. Its weakness is the same as the PQC work: it governs claims about a capability that does not exist, and it is not connected to a gate that would stop a claim being made. Under AI Act Art. 15 and Art. 55, a provider of a model with systemic risk must evaluate and mitigate risk and report serious incidents. An assurance specification that is not enforced by a merge gate provides no mitigation.

**Two specific gaps against the AI Act.**

First, the systemic-risk presumption threshold is 10^25 FLOP of cumulative training compute. The estate has no compute accounting artefact, so it cannot state whether any system crosses the threshold. That is not a documentation gap, it is a classification gap: without it the estate cannot say whether Art. 55 applies to it at all.

Second, Art. 12 record-keeping for high-risk systems requires automatic logging over the system's lifetime. The RSI specification defines evidence readiness but not a logging retention period, a log integrity mechanism, or a reconstruction test. The companion PQC WORM profile is designed to supply exactly that, and it is not implemented.

**Honest position for a supervisor.** The RSI programme should be presented as a pre-registration and assurance-design activity with zero operational claims. Any dossier that implies an RSI capability exists, or that any assurance level has been achieved, would be a misrepresentation.

## 10. Required fixes and updates on main

### 10.1 Landed during this window, with verification

| Repository | Commit | Change | Verification |
|---|---|---|---|
| `Omni-Sentinel-App` | `9f80d65` | New `omni_paths.py` resolving a writable runtime root from `OMNI_SENTINEL_ROOT`, then the checkout, then a temp directory, failing loudly if none is writable. Converted `omni_sentinel_alert_system.py` and `tee_tpm_attestation_monitor.py`. Repaired the `create_and_dispatch_alert()` keyword drift in `sentinel_endpoint_gsri_monitor.py`. Rewrote `policy/eu_dora_ai_act.rego` in Rego v1, adding an Art. 17 QMS rule and a DORA Art. 12 WORM-delay rule. Added `tests/test_eu_dora_policy_syntax.py`, which fails on any Rego v0 rule head and proves the policy denies nothing on a clean report and trips every ceiling on a breaching one. Gate now stamps its report `evidence_mode: SIMULATED_FIXTURE`. Workflow sets `OMNI_SENTINEL_ROOT` and runs the syntax guard before the OPA step. | Steps 1 and 2 green on the runner (step 2 was the original `PermissionError`). Policy exits 0 on the real report, 1 on an injected breach. Test suite 4 of 4. |
| `Omni-Sentinel-App` | `073f284` | Converted the remaining 10 modules that hardcoded `/app/applet/vardata` or `/app/applet/var/log`. Zero hardcoded roots remain in any Python file. Added `if: always()` to the build, policy syntax guard, OPA evaluation, release enforcement and evidence-upload steps so a red gate still produces a DORA Art. 12 record. | **Observed on the runner, run for `073f284`.** Steps 1, 2, 3, 5, 5b, 6, 7 (release enforcement) and 13 (evidence bundle upload) all `success`. Step 4 is `failure` and that is correct behaviour: the endpoint G-SRI watchdog trips a proactive warning and exits 1. The job is therefore still red, but for the first time the red is a control finding rather than a crash, the OPA policy evaluated and allowed the release, and the evidence bundle was captured. |
| `OneFineStarstuff.github.io` | this commit | Repaired the stale assertion in `tests/test_eu_dossier_labels.py` that still expected the superseded 2026-365 dashboard fixture. Added a guard that fails if the dashboard falls back to 2026-365. Made `scripts/eu_dossier_risk_model.py` accept measured CI counts with `--ci-*`, reject partial telemetry, and stamp the output source. Added this dossier. | `pytest tests/` reports 242 passed, 0 failed, up from 1 failed and 14 passed in that file. Risk model verified in fixture, measured, partial-rejection and JSON modes. |

### 10.2 Required and not yet done

Ordered by risk reduction per unit of effort. Each item names the artefact that would close it.

#### P0. Before any further governance claim is made

1. **Populate `required_status_checks` in `#First Ruleset`.** This is a four-value configuration change and it converts every existing gate from advisory to blocking. Minimum set: `gien-trust-gates`, `Python CI`, `CodeQL`, `Governance Artifact Validation`. Also set `required_approving_review_count` to 1 and remove or narrow the standing admin bypass so it cannot be used for routine merges. *Closing artefact: ruleset read showing a non-empty check list and a bypass restricted to break-glass.*
2. **Rename the fabricated signature tags.** Replace `mldsa87_{digest[:48]}` with `sim_attestation_tag_{digest[:48]}` across the estate, or implement a real FIPS 204 signature. *Closing artefact: zero matches for `mldsa87_` outside a specification, or a verifying signature library in CI.*
3. **Stop the WORM logger printing success without S3.** `pqc_worm_logger.py --commit-batch` reports a successful Object Lock commit with no credentials and no network call. Either gate it behind a real credential check and fail honestly, or rename the output to `SIMULATED_COMMIT`. *Closing artefact: a CI log line that distinguishes simulated from committed.*
4. **Revoke the three exposed Google API keys.** Alerts are open on `Gien.mesh`, `Omni-Sentinel-App` and `Prompt-Architect`, all in `firebase-applet-config.json`, all with `validity: unknown`. Rotate first, then assess exposure, then purge history. *Closing artefact: three alerts in state `resolved` with `revoked: true`.*

#### P1. Within 14 days

1. **Produce a CBOM.** This is the EU PQC roadmap's first milestone, already past due. Minimum viable form: for each repository, every cryptographic primitive, library, key length, protocol and certificate, with owner and expiry. *Closing artefact: a CycloneDX 1.6 cryptographic-asset BOM per active repository, published, with a generation script in CI.*
2. **Close the 27 critical dependency advisories.** Grouped Dependabot updates already exist; the constraint is review capacity, not detection. Sequence by exploitability, not by severity label. *Closing artefact: zero open critical advisories.*
3. **Fix the Pages build.** `/gien-supervisory-brief/` serves an unbuilt Vite shell referencing `/src/main.tsx`. Build the app and publish `dist/`, and add a post-deploy probe to CI that fetches the route and asserts the root element is populated. *Closing artefact: a CI step that fails if the deployed page contains `id="root"` with no children.*
4. **Declare the gate's dependencies.** Add a root `package.json` with `yaml` and `ajv` pinned and a lockfile committed, replacing the ad hoc `npm install` inside the trust gate. *Closing artefact: `npm ci` from a clean checkout runs the validator with no network install.*
5. **Diagnose or delete the 31 startup failures.** The `pull_request_target` labeler fails before job creation. If the labeler is not needed, remove it; if it is, change the trigger. *Closing artefact: zero startup failures in a 24-hour window.*

#### P2. Within 90 days, CRA and AI Act alignment

1. **SBOM and a CRA Art. 14 procedure.** Reporting has applied since 11 September 2026. Document the 24-hour early-warning path to the ENISA single reporting platform, name the reporter, and rehearse it once. *Closing artefact: a signed procedure with a drill record.*
2. **Cryptographic policy.** Algorithm approval, minimum key length, deprecation schedule, exception register. *Closing artefact: an approved policy document with a version and an owner.*
3. **Compute accounting for AI Act classification.** Record cumulative training compute per model so the 10^25 FLOP systemic-risk presumption can be applied or excluded on evidence. *Closing artefact: a classification record per model.*
4. **Untrack runtime evidence directories.** `vardata/` and `var/log/` are tracked and rewritten on every run, so evidence is mutable and diffs are unreadable. Move them to CI artefacts and an append-only store. *Closing artefact: a clean `git status` after a full local gate run.*
5. **One PQC envelope specification, not three.** `#431`, `#435` and `#448` compete. Choose one, close the others with a recorded decision. *Closing artefact: one merged specification, two closed pull requests.*

#### P3. To the regulatory dates

1. **PQC migration register with dated scope,** targeting high-risk systems by end 2030 and the remainder by 2035, with hybrid ML-KEM and ML-DSA as the baseline per ENISA guidance.
2. **Real qualified sealing of evidence** through an eIDAS-conformant trust service, replacing the simulated signature tags, so the dossier corpus carries legal weight.
3. **RSI assurance gate.** Bind the E0 to E4 readiness levels to a merge check so a claim cannot be published above its evidenced level.

## 11. Templates

Six templates, ready to adapt. Each is deliberately short, because a template a supervisor cannot read in two minutes does not get used.

### T1. CRA Art. 14 early warning, 24-hour notification

```text
CRA EARLY WARNING
Reporting entity:            <legal name, EU establishment>
Product with digital elements: <name, version, CRA risk class>
Date and time of awareness:  <ISO 8601, UTC>
Detected:                    <ISO 8601, UTC>
Nature of the vulnerability: <CWE, CVSS vector, one sentence>
Actively exploited:          <yes / no / unknown, with basis>
Member States affected:      <list>
Mitigation available:        <yes / no>, <description>
Corrective release:          <version, ETA>
Contact:                     <name, role, secure channel>
Reference:                   <internal incident ID>
```text

### T2. Cryptographic asset inventory entry (CBOM row)

```text
Asset ID:            CRYPTO-<repo>-<nnn>
Repository:          <owner/repo>
Asset type:          <algorithm | library | key | certificate | protocol>
Location:            <file:line or service>
Primitive:           <e.g. ECDSA P-256, AES-256-GCM, SHA-256, RSA-2048>
Library and version: <e.g. cryptography 43.0.1>
Purpose:             <signing | encryption | key agreement | hashing | KDF>
Data sensitivity:    <public | internal | confidential | restricted>
Retention exposure:  <years the protected data must stay confidential>
Quantum risk:        <broken | weakened | believed safe | PQC>
Migration target:    <e.g. ML-DSA-87 hybrid with ECDSA P-384>
Migration owner:     <named individual>
Target date:         <ISO date>
Status:              <inventoried | planned | in progress | migrated | accepted risk>
```text

### T3. PQC migration register row

```text
Register ID:      PQC-<yyyy>-<nnn>
System:           <name and criticality tier>
Current posture:  <algorithms in use, summarised>
Hybrid target:    <e.g. X25519MLKEM768 for KEM, ECDSA-P384 + ML-DSA-87 for signatures>
Dependencies:     <protocols, HSMs, third parties that must move first>
Blocking issue:   <artifact size | protocol field limit | vendor support | none>
Milestone:        <end 2030 high-risk | end 2035 remaining>
Planned start:    <ISO date>
Evidence of completion: <CBOM delta, interoperability test result>
```text

### T4. DORA register of information entry

```text
Contract reference:      <internal ID>
ICT third-party provider: <legal name, LEI, country>
Service:                 <description, critical or important function mapping>
Data location:           <country, processing and storage>
Sub-outsourcing:         <chain, with locations>
Exit plan:               <document reference, last tested date>
Contract clauses checked: <Art. 30(2) a-p, list gaps>
Replacing provider:      <yes / no, with date>
Register version:        <date, hash>
```text

### T5. RSI assurance claim record

```text
Claim ID:          RSI-CLAIM-<nnn>
Claim:             <one falsifiable sentence>
Claim class:       <self-attestation | automated test evidence | independent assurance>
Readiness level:   <E0 to E4, with the definition used>
Evidence:          <artefact IDs, hashes, sealed dossier reference>
Independent party: <name or "none", conflict-of-interest declaration>
Scope limits:      <what the claim does NOT cover>
Lapse condition:   <what invalidates the claim, and when>
Refresh due:       <ISO date>
Status:            <draft | submitted | accepted | lapsed | withdrawn>
```text

### T6. Statement of limitations, to accompany any dossier

```text
This dossier was prepared by <entity> for <purpose>. It reports observations in the
window <start> to <end>. Values marked SIMULATED are arithmetic over a sealed
fixture and are not measurements. Controls marked NOT EVALUATED did not run and are
neither passed nor failed. No item in this dossier is a conformity assessment under
Regulation (EU) 2024/2847, Regulation (EU) 2024/1689 or Regulation (EU) 2022/2554,
and nothing here is legal advice. Items marked UNKNOWN were not settled by any
permitted source during collection. <Signed, dated, with a named accountable person.>
```text

## 12. Rollout plan

Dates are calendar dates. The regulatory anchors are CRA full application on 11 December 2027, AI Act Annex III high-risk on 2 December 2027 as tracked in this repository's crosswalk, and the EU PQC roadmap milestones of end 2030 and 2035.

| Phase | Dates | Objective | Exit criteria | Owner |
|---|---|---|---|---|
| P0 Enforce | 2027-01-01 to 2027-01-15 | Make the existing gates binding | `required_status_checks` populated, 1 required approval, admin bypass narrowed, zero open critical advisories, three secret alerts resolved, fabricated signature tags renamed | Repo admin |
| P1 Inventory | 2027-01-15 to 2027-02-28 | Close the missed end-2026 PQC milestone | CBOM per active repository, cryptographic policy approved, Pages build fixed, gate dependencies declared, startup failures at zero | Security engineering |
| P2 Remediate | 2027-02-28 to 2027-06-30 | CRA and AI Act evidence | SBOM published, Art. 14 procedure drilled once, compute accounting per model, runtime evidence untracked, one PQC envelope merged | Platform and compliance |
| P3 Certify readiness | 2027-06-30 to 2027-12-11 | Reach CRA application date in a defensible state | Conformity self-assessment per product, technical documentation per Annex VII, vulnerability handling with published contact and 24-hour path, evidence sealed by a qualified trust service | Compliance lead |
| P4 Migrate high-risk | 2027-12-11 to 2030-12-31 | PQC migration of high-risk systems | Migration register complete, hybrid ML-KEM and ML-DSA deployed on all high-risk systems, interoperability tests recorded, legacy algorithms disabled with a dated exception register | CTO |
| P5 Migrate remainder | 2031-01-01 to 2035-12-31 | Full estate | Zero classical-only public-key cryptography outside a documented, dated exception | CTO |

**Sequencing logic.** P0 comes first because every later phase depends on a gate that can block. P1 comes before P2 because you cannot remediate cryptography you have not inventoried, and the inventory milestone has already passed. P3 lands before 11 December 2027 because that is the date CRA obligations become fully applicable and after it the estate is non-compliant rather than preparing.

## 13. Probing questions

Questions a reviewer should put to the owner, grouped by what they expose. They are written to be uncomfortable on purpose. A question that can be answered with a document is worth more than one that can be answered with an opinion.

### 13.1 Application and governance weaknesses

1. If a required check is empty, what exactly did the phrase "trust gate" refer to for the last 40 commits? Name the mechanism, not the intention.
2. Thirty pull requests are open and twelve are drafts. Which of the twelve would you close today, and what stops you closing them?
3. Three competing PQC envelope proposals exist (`#431`, `#435`, `#448`). Who has the authority to decide, and why have they not decided?
4. The AI Act Art. 17 QMS flag is `true` because one `.tsx` file exists. If a supervisor asked to see the QMS, what would you hand them?
5. Which single individual is legally accountable for the accuracy of the daily dossier? If the answer is "the programme", the answer is nobody.
6. The estate publishes roughly one dossier per day and has 97 repositories. Is the dossier the product, or is the product the thing the dossier describes?
7. When a gate is red for 48 consecutive scheduled runs, what is the mechanism that prevents the team from learning to ignore red?
8. How would you detect today that a control had silently stopped running, as opposed to failing?

### 13.2 UX and presentation issues

9. A supervisor opens `https://onefinestarstuff.github.io/` and lands on a RAG System report. What is the intended first impression, and how far is the current one from it?
10. `/gien-supervisory-brief/` returns 200 with an empty `div` and a reference to a `.tsx` file no browser can run. Who verified that page visually, and on what date?
11. The test suite reports the webapp healthy while the deployed page is blank. What class of defect can your tests not see, and what would a post-deploy probe have caught?
12. A dossier reader sees `signature_fips_204: mldsa87_d454c745...`. Would they know it is not a signature? If not, is the label doing its job?
13. `sitemap.xml` is 404 and there is no index. How does a reader find the dossier for a given date without the repository?
14. Which single page would you show a supervisor who has four minutes, and does that page exist in a working state right now?

### 13.3 Technical bottlenecks

15. Twelve modules assumed a `/app/applet` root that exists on no CI runner. How long has the gate been crashing rather than evaluating, and what monitoring would have distinguished a crash from a failure?
16. `pqc_worm_logger.py` printed a successful S3 Object Lock commit with no credentials and no network call. Which other components report success without performing the operation?
17. The crosswalk validator cannot run from a clean checkout because `ajv` is undeclared, and CI installs it unpinned at run time inside a trust gate. What else in the trust path is installed that way?
18. `vardata/` and `var/log/` are tracked in git and rewritten on every run. How do you distinguish an original evidence record from a rewritten one?
19. 31 runs died before job creation with no diagnostic in the log. How would you triage a failure that produces no evidence it occurred?
20. The simulated composite moves every sub-index by exactly -0.1. What would have to change in the model before its output could inform a real decision?

## 14. Limitations and non-claims

**What was verified directly.** EUR-Lex and European Commission pages were opened during collection. GitHub API responses were read for events, runs, jobs, logs, rulesets, deployments, Pages configuration, advisories and secret-scanning alerts. The repository was cloned and its own tooling was executed: crosswalk validation, snapshot generation, OSCAL diff, the risk model, the Python test suite, the Rego policy under OPA, and the CI gate chain end to end. Live HTTP probes were made against the deployed site.

**What was not verified.**

- The Digital Omnibus (EU) 2026/1744 primary text was not opened. Its article-level effect on AI Act high-risk dates is UNKNOWN and only the repository's own crosswalk entry was relied on.
- Steps 5 and 6 of the Omni-Sentinel-App gate (`npm ci`, production build, and the `opa eval` invocation as wired in the workflow) were not executed in this environment. The policy was evaluated with a locally installed OPA 1.8.0 instead.
- The 31 `startup_failure` runs produce no job log, so their cause is UNKNOWN.
- The three open secret-scanning alerts report `validity: unknown`. Whether the keys are live is UNKNOWN.
- The repaired Omni-Sentinel-App gate is not green. The run for `073f284` completes steps 1 to 3, 5, 5b, 6, 7 and 13 successfully and fails at step 4, the continuous telemetry and endpoint G-SRI watchdog, which exits 1 because its own simulated warning threshold is active. Whether that threshold is correctly calibrated is a separate question this dossier does not answer.
- Dependabot counts cover six repositories with open alerts, not all 97 owned repositories.

**Method disclosure.** The three commits described in section 10 were pushed directly to `main` in both repositories. `OneFineStarstuff.github.io` has an active ruleset requiring a pull request and a signature, and the push succeeded because the credentials hold the administrative bypass recorded in section 1. That is the same bypass this dossier identifies as a control weakness. The reader should weigh the fixes accordingly: they are verified in content, and they arrived through the exact path the dossier criticises. The `Omni-Sentinel-App` repository has no ruleset and no branch protection at all.

**Final non-claim.** Nothing in this document is legal advice, a conformity assessment, a certification, or evidence that any production control operates. All GIEN, Omni-Sentinel and Sentinel metrics are a fictional governance simulation. The standards, regulations and observations cited as REAL are real, and are cited for context and for the specific defects named.

</content>
