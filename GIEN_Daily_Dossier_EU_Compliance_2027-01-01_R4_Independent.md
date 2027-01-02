<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier, GIEN-EU-2027-004 (daily close, 2027-01-01, independent re-performance collection)</title>
<abstract>Regulator-ready daily-close dossier for the GIEN/Sentinel estate at github.com/OneFineStarstuff, collected independently at 2027-01-01 16:20 UTC. It separates REAL observations (EUR-Lex identifier resolution, GitHub API telemetry, ruleset configuration, git history, local test, policy and crosswalk executions, a live browser sweep of the supervisory console) from SIMULATED governance fixtures. The rolling 24-hour window measured 683 GitHub Actions runs, of which 681 completed: 500 success (73.42 percent), 90 action_required (13.22), 50 failure (7.34), 33 startup_failure (4.85), 8 cancelled (1.17). Thirteen commits landed on the governance main line, 86 pull requests are open with 19 drafts and an oldest age of 77 days, and the main-branch ruleset still requires no status check and no approving review. The real OSCAL crosswalk diff is revision 1165 to 1165 across 18 regimes, unchanged, exit 0, re-verified against HEAD~1, HEAD~5, HEAD~15 and HEAD~40. The simulated systemic-risk composite is 15.0833, band GREEN, badged SIMULATED. A measured Control Effectiveness Index scores 40.0 percent over 15 controls; the four-point rise over the previous revision is a correction of evidence, not an improvement in control. Three corrections of record are made against earlier revisions. Nothing here is legal advice, a conformity assessment, or evidence of a production control.</abstract>
<content>

# GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier

| Field | Value |
|---|---|
| Dossier ID | GIEN-EU-2027-004 |
| Window | rolling 24 hours, 2026-12-31 16:20 UTC to 2027-01-01 16:21 UTC |
| Window status | **DAILY CLOSE, independent re-performance.** Collected in a separate session from `GIEN-EU-2027-002` (Rev 3, collection 15:54 to 16:10 UTC) and from the open pull request #449, which carries a parallel Rev 4 from another session. Where the three disagree, section 1 records the disagreement and this collection's evidence. |
| Evidence collection | 2027-01-01, 16:20 to 16:45 UTC |
| Estate | `OneFineStarstuff` GitHub account |
| Primary repository | `OneFineStarstuff/OneFineStarstuff.github.io`, branch `main` at `efd859ee`, public |
| Running application | `gien-platform`, the GIEN supervisory governance console, 24 routes, served from source at host port 3000 |
| Classification | Public supervisory demonstration. Not legal advice, not a conformity assessment, not a filing. |
| Supersedes | Nothing. It is a second, independent measurement of the same day and should be read alongside `GIEN-EU-2027-002`. |

## 0. How to read the evidence labels

Every claim carries one of four labels. The distinction is the point of the document.

| Label | Meaning |
|---|---|
| **REAL** | Retrieved from an authoritative source during this collection and reproducible from the citation. |
| **SIMULATED** | Arithmetic over a sealed fixture. Badged wherever it appears. Not a measurement, not a probability. |
| **NOT EVALUATED** | The control did not run. This is not a pass and not a fail, and the estate must stop reporting it as either. |
| **UNKNOWN** | No permitted source settled it. Recorded as unknown rather than answered "no". |

## 1. Executive result

**The gate is still not a gate, and this collection now has the configuration that proves it rather than an inference from failures.**

The active main-branch ruleset `#First Ruleset` (id 3073436, last updated 2026-12-31T12:09:13Z) returned these parameters at 16:22 UTC. **REAL.**

| Parameter | Measured value | Consequence |
|---|---|---|
| `required_status_checks` | `[]` | No check can block a merge. |
| `strict_required_status_checks_policy` | `true` | Meaningless with an empty list: it would only require branches to be up to date against required checks that do not exist. |
| `required_approving_review_count` | `0` | No approving review is required. `require_code_owner_review: true` and `require_last_push_approval: true` are present but cannot produce a required approval at a count of zero. |
| `do_not_enforce_on_create` | `true` | Branch creation is exempt. |
| `required_signatures`, `required_linear_history` | present | Genuinely enforced. |
| `code_scanning` (CodeQL, `high_or_higher`, `errors`) | present | A real threshold, but it is a ruleset rule, not a required status check. |
| `current_user_can_bypass` | `"never"` | The authenticated actor cannot bypass the ruleset. |

The measured outcome matches the configuration. In the window, 181 of 681 completed runs were not successful, including 33 that died before a job existed, and the main line still advanced by 13 commits. The estate's own documentation describes a release gate. The platform configuration contains no required check.

**Three corrections of record.** A daily dossier that repeats a previous revision's error is worse than no dossier, so each correction is stated with the evidence that displaces it.

| # | Earlier claim | What this collection measured | Why it matters |
|---|---|---|---|
| 1 | Rev 3: "30 open pull requests, oldest #336 opened 2026-12-07" | **86 open pull requests, 19 drafts, oldest #166 opened 2026-10-16T15:31:27Z, 77 days old.** 2 were created in the window. **REAL**, `/pulls?state=open` paginated to exhaustion. | 30 is the default page size of a single unpaginated listing. The backlog is nearly three times the reported size, and the oldest change is 77 days old, not 25. |
| 2 | Rev 3: "a bypass actor with `RepositoryRole` ID 5 holds `bypass_mode: always`" | The ruleset document returned **no `bypass_actors` array** and `current_user_can_bypass: "never"`. The claim is **not reproduced**. | An always-on administrative bypass is a serious finding. It must be either proven or withdrawn. It is withdrawn here and recorded as **UNKNOWN**: this collection cannot show a bypass exists, and cannot show the earlier reading was wrong. |
| 3 | Rev 3: "`pytest tests/` is 242 passed" | From a clean environment, `pytest tests/` is **239 passed, 3 failed**: `ModuleNotFoundError: No module named 'psutil'` raised at `omni_sentinel_cli.py:51`. With `psutil` installed, **242 passed**. | `psutil` is imported by the CLI but declared in no requirements file on main, so a clean checkout cannot run the suite. The earlier figure was true only in an environment that already had it. |

**What did not change, and must not be reported as improvement.** The control that should connect tooling to a release decision is still absent. The 33 startup failures still produce no diagnostic. No cryptographic asset inventory exists. No SBOM is produced. The simulated risk composite still moves by arithmetic over a fixture, not by measurement.

## 2. Authoritative EU legal and standards basis

Identifiers are given so a supervisor can open the primary text rather than a summary. Each EUR-Lex ELI address below returned HTTP 200 at 16:24 UTC on 2027-01-01 (**REAL**, reachability only). The article-level requirements were read in the 15:54 UTC collection of GIEN-EU-2027-002 and are **carried forward, not re-read in this collection**; treat the requirement column as sourced from that reading.

| Instrument | Identifier | State as at 2027-01-01 | What it requires of this estate |
|---|---|---|---|
| Cyber Resilience Act | Regulation (EU) 2024/2847, OJ L 2024/2847, 20.11.2024. ELI `data.europa.eu/eli/reg/2024/2847/oj` | In force. Art. 14 reporting applies from 11 September 2026. Full application 11 December 2027. | Secure-by-default design, vulnerability handling, SBOM, coordinated disclosure, and 24-hour early warning of actively exploited vulnerabilities to the ENISA single reporting platform. |
| AI Act | Regulation (EU) 2024/1689. CELEX 32024R1689 | In force. Prohibitions and literacy from 2 February 2025. GPAI Chapter V from 2 August 2025. AI Office enforcement from 2 August 2026. | Art. 9 risk management, Art. 12 record-keeping, Art. 15 accuracy and robustness, Art. 17 quality management system, Annex IV technical documentation, Art. 55 systemic-risk duties. |
| AI Act deferral (Digital Omnibus) | Referenced in this repository as Digital Omnibus (EU) 2026/1744, crosswalk control `EUAI-02` | Annex III standalone high-risk obligations reported deferred to 2 December 2027; Annex I product-embedded to 2 August 2028. | **UNKNOWN at article level.** The primary OJ text was not opened in either collection; only the repository's crosswalk entry is available. Do not set a deadline from it without reading the text. |
| DORA | Regulation (EU) 2022/2554. CELEX 32022R2554 | Applicable from 17 January 2025. | Art. 5 to 16 ICT risk management, Art. 9 protection and prevention, Art. 12 logging and backup, Art. 25 testing, Art. 28 to 30 third-party risk and the register of information. |
| DORA register of information RTS | Commission Delegated Regulation (EU) 2024/2956 | In force. | Contracts, providers and critical functions must resolve to the same identifiers. |
| NIS2 | Directive (EU) 2022/2555. CELEX 32022L2555 | Transposition deadline 17 October 2024. Commission referred four Member States to the Court of Justice on 8 July 2026 over delays. | Art. 21 risk-management measures, Art. 23 incident reporting, Art. 20 management-body accountability. |
| NIS2 technical requirements | Commission Implementing Regulation (EU) 2024/2690, 17 October 2024. ELI `data.europa.eu/eli/reg_impl/2024/2690/oj` | In force since November 2024. | Over 150 technical and methodological requirements for Art. 21(2), including cryptographic policy and supply-chain security. |
| eIDAS 2 | Regulation (EU) 2024/1183. ELI `data.europa.eu/eli/reg/2024/1183/oj` | In force 20 May 2024. Wallet implementing acts in force 24 December 2024. Member States to offer at least one EUDI Wallet by end 2026; relying-party acceptance by end 2027. | Qualified signatures, seals, timestamps and archives for any evidence the estate presents as legally durable. |
| EU PQC roadmap | Commission Recommendation of 11 April 2024; NIS Cooperation Group Coordinated Implementation Roadmap published 23 June 2025; survey feedback 2 September 2026 | **First milestone, end 2026, has passed.** Cryptographic asset inventory, governance and a migration plan were due. High-risk systems by end 2030; remaining systems by 2035. | A cryptographic bill of materials and a migration register are the first deliverable, and they are overdue. |
| ENISA Threat Landscape 2026 | Published 22 September 2026, period January to December 2025 | Current annual threat reference. | Threat-informed risk assessment. |
| ENISA PQC integration study | Post-Quantum Cryptography: current state and quantum mitigation; PQC integration study | Current. | Hybrid schemes as the migration baseline; artefact-size and protocol-integration constraints. |

**Honesty note on the PQC roadmap.** It is a Commission Recommendation delivered through the NIS Cooperation Group, not a regulation. It binds Member States politically and sets the expectation supervisors will apply. 2030 is the hard date for high-risk systems; 2035 is a planning horizon, not a universal statutory deadline. Citing the roadmap as law would overstate it.

## 3. Twenty-four hour telemetry

### 3.1 CI runs

**REAL.** GitHub Actions runs API, `created` filter for 2026-12-31 and 2027-01-01, paginated to exhaustion (1,314 runs fetched), then filtered to `created_at` inside the window. 683 runs were created in the window; 681 had completed at collection time.

| Conclusion | Count | Share of 681 completed |
|---|---|---|
| success | 500 | 73.42 percent |
| action_required | 90 | 13.22 percent |
| failure | 50 | 7.34 percent |
| startup_failure | 33 | 4.85 percent |
| cancelled | 8 | 1.17 percent |
| **non-success total** | **181** | **26.58 percent** |
| in progress, pending (excluded) | 1, 1 | not a conclusion |

Trigger distribution: `pull_request` 372, `push` 204, `dynamic` 74, `pull_request_target` 33.

Highest-volume workflows: `gien-trust-gates` 77 runs; then nine workflows at 41 runs each (`Deno`, `Docker Image CI`, `Governance Artifact Validation`, `Jekyll site CI`, the Super Linter workflow, `Makefile CI`, `Next.js validation`, `NodeJS with Webpack`, `Sentinel Governance Gates`).

Non-success runs by workflow:

| Workflow | Non-success runs | Reading |
|---|---|---|
| Pull Request Labeler | 33 | All `startup_failure`, all on `pull_request_target`. See 3.2. |
| Python CI | 23 | 16 `failure`, 7 `action_required`. Concentrated on the dossier and PQC branches. |
| Super Linter workflow | 16 | 9 `failure`, 7 `action_required`. Documentation lint, consistent with dossier churn. |
| gien-trust-gates | 11 | 4 `failure`, 7 `action_required`. The gate itself. |
| Runnable Assurance (Sentinel v2.4) | 10 | 9 `failure`, 1 `action_required`. |
| Nine workflows at 8 | 72 | 7 `action_required` plus 1 `failure` each. The `action_required` cluster is the first-time-contributor approval queue, not a defect. |
| Codespaces devcontainer | 7 | 5 `cancelled`, 1 pending, 1 in progress. Environment, not product. |
| Governance Artifacts Validate | 3 | 2 `action_required`, 1 `failure`. |
| Dependabot npm_and_yarn | 3 | All `cancelled`. |
| Federated ZK Docs Validation, Governance Docs Lint | 2 each | 1 `action_required` plus 1 `failure` each. |
| Governance Artifacts CI | 1 | `action_required`. |

### 3.2 The 33 startup failures, investigated

**REAL.** This is the most expensive failure class in the estate because it produces no diagnostic and trains reviewers to treat red as noise. Rev 3 recorded the count and the absence of a diagnostic. This collection tested the plausible causes.

| Test | Result |
|---|---|
| Run detail for `53164657186` (16:17:11Z, PR #449) | `conclusion: startup_failure`, `jobs_url` returns `total_count: 0`. No job ever existed. |
| Check-suite `143808908982` | `total_count: 0`. No check run, therefore no annotation. |
| Workflow YAML parsed with a strict YAML parser | Parses cleanly. Keys: `name`, `permissions`, `on`, `jobs`. Syntax is not the cause. |
| Pinned action `actions/labeler@8558fd7…` | Resolves, HTTP 200. |
| Pinned action `actions/checkout@11bd719…` | Resolves, HTTP 200. |
| History | The last 30 runs of this workflow, 03:45Z to 16:17Z, are all `startup_failure`. No successful run appears in the sample. |

**Conclusion: cause UNKNOWN.** The three hypotheses this collection could test are eliminated. What remains is platform-side: event permission, repository-level Actions policy for `pull_request_target`, or an organisation rule that blocks the workflow before job creation. That must be resolved in repository settings, not in the file.

**Required action.** A workflow that has never succeeded, produces no diagnostic and gates nothing should be either removed or repaired. Leaving it red is the worst of the three options, because it teaches every reviewer that a red mark on a pull request means nothing.

### 3.3 Repository activity and backlog

**REAL.** 13 commits landed on the main line inside the window, between `d29e852` (03:23Z) and `efd859ee` (16:01Z): five documentation and dossier commits, four dashboard hardening commits closing HTML injection sinks, two merge commits, one workflow hardening commit, one fixture update.

| Metric | Value |
|---|---|
| Open pull requests | 86 |
| Drafts among them | 19 |
| Oldest open pull request | `#166`, opened 2026-10-16T15:31:27Z, 77 days old |
| Opened inside the window | 2, including `#449` (a parallel Rev 4 dossier from another session) |
| Competing PQC envelope proposals | 3 (`#431`, `#435`, `#448`), 1,839 added lines in `#448` alone, reported `blocked` |

The backlog is the finding. 86 open pull requests, 19 of them drafts, and a 77-day-old head is a change-management throughput constraint in DORA Art. 6 terms: unreviewed change accumulates and drifts from the security posture of main. Three parallel implementations of one control is a specification problem, not a capacity problem.

### 3.4 Deployment telemetry

**NOT EVALUATED in this collection.** The deployments endpoint was not queried inside the request budget of this session, so this dossier makes no claim about deployment count, environment names or Pages state. Rev 3 recorded eight `Preview` deployments in a 78-minute span ending 15:43:52Z; that observation stands for its own window and is not extended here.

## 4. Simulated systemic-risk indices

**SIMULATED.** Produced by `scripts/eu_dossier_risk_model.py`. Deterministic: no wall clock, no randomness, no network. Weights are explicit analyst choices, equal across six sub-indices, printed so a reviewer can replace them.

| Index | Value | Delta | Band |
|---|---|---|---|
| C-SRI, cryptographic | 12.0 | -0.1 | GREEN |
| G-SRI-VII, governance | 24.2 | -0.1 | AMBER |
| A-SRI, agentic | 15.2 | -0.1 | GREEN |
| P-SRI, platform | 10.5 | -0.1 | GREEN |
| CGR-I, containment governance | 15.0 | -0.1 | GREEN |
| CCR-I, continuous control | 13.6 | -0.1 | GREEN |
| **Composite, weighted mean, one sixth each** | **15.0833** | **-0.1** | **GREEN, ceiling 20.0** |

Arithmetic check: (12.0 + 24.2 + 15.2 + 10.5 + 15.0 + 13.6) / 6 = 90.5 / 6 = 15.0833.

**What this composite is not.** It is a weighted mean of six numbers transcribed from a sealed fixture. It is not telemetry, not a probability of failure, not a supervisory measure, and not comparable across entities. Every sub-index carries the same delta of -0.1 because the fixture was authored that way, not because six independent measurements moved together. The band is a formatting convention.

The script was executed with this window's measured CI counts, so the CI posture printed beside the composite is measured rather than fixture:

```text
$ python3 scripts/eu_dossier_risk_model.py --ci-success 500 --ci-action-required 90 \
    --ci-failure 50 --ci-cancelled 8 --ci-startup-failure 33
SIMULATED EU supervisory composite (weighted mean of six fixture sub-indices): 15.0833 (delta -0.1) band GREEN
CI runs in window: 681 success 73.42% action_required 13.22% [source: MEASURED]
```

Partial telemetry is still rejected rather than blended: passing only `--ci-success 500` exits with `partial CI telemetry is not accepted`. **REAL**, reproduced.

## 5. Control Effectiveness Index, measured

**REAL.** Fifteen controls, equal weight, scored 0 (absent or ineffective), 0.5 (partial or conflicting evidence) or 1 (effective). Scored from sections 1 to 3, 6 and 8. Published so the weighting can be disputed.

| # | Domain | Control | Score | Basis |
|---|---|---|---|---|
| G1 | Governance | Required status checks configured | 0 | `required_status_checks: []` in ruleset 3073436. |
| G2 | Governance | Independent approval before merge | 0 | `required_approving_review_count: 0`. |
| G3 | Governance | No standing administrative bypass | 0.5 | `current_user_can_bypass: "never"` and no `bypass_actors` array returned; the always-on bypass asserted in Rev 3 was not reproduced. Scored partial because the evidence conflicts, not because the control is known good. |
| G4 | Governance | Signed commits and linear history | 1 | `required_signatures` and `required_linear_history` both active. |
| G5 | Governance | Evidence artefacts immutable | 0.5 | The gate uploads an evidence bundle, but `vardata/` and `var/log/` are tracked in git and rewritten on each local run. Observed directly in this collection: running `pytest tests/` rewrote two tracked files, `artifacts/validator-output.json` and `artifacts/validator-output-fail.json`. A test run mutates committed evidence. |
| G6 | Governance | A failing gate blocks release | 0 | 181 non-success runs in the window; the main line advanced 13 commits. |
| D1 | DevSecOps | SAST across active repositories | 0.5 | CodeQL is in the ruleset for this repository; carried from Rev 3, not re-measured here. |
| D2 | DevSecOps | Dependency advisories remediated within SLA | 0 | Rev 3 measured 423 open advisories, 27 critical, across six repositories. Not re-measured: the advisory endpoints require authentication this collection did not use. Scored on the carried figure and flagged. |
| D3 | DevSecOps | Secret scanning detection and remediation | 0.5 | Carried: detection on, 3 alerts open, none revoked. Not re-measured. |
| D4 | DevSecOps | Actions pinned to immutable SHAs | 1 | Both action references in the labeler workflow resolve; Rev 3's single residual unpinned reference is on a commented line. |
| D5 | DevSecOps | Gate evaluates its policy | 0.5 | Rego v0 parse error repaired earlier; end-to-end green reported in `efd859ee`'s message but not re-verified here. |
| D6 | DevSecOps | Deployment verification matches the claim | 0.5 | Carried from Rev 3: Pages returns 200 while the flagship route serves an unbuilt source shell. |
| C1 | Cryptographic | Cryptographic inventory, CBOM | 0 | Repository-wide search for CBOM, cryptographic bill of materials and CycloneDX crypto assets returns prose only, no artefact. |
| C2 | Cryptographic | PQC algorithm profile implemented | 0.5 | `ML-DSA`, `ML-KEM` and `Dilithium` appear only in documentation and in generator string literals. The single `import oqs` in the tree is inside a Python string that generates sample code, and it names `Dilithium5`, the round-3 name, not FIPS 204 ML-DSA-87. Nothing invokes a PQC library. |
| C3 | Cryptographic | Hybrid migration path documented | 0.5 | Discussed in `GIEN_PQC_STANDARDS_ADDENDUM.md`; not implemented. |
| C4 | Cryptographic | Qualified electronic signature or seal | 0 | No qualified trust service provider, no eIDAS-conformant seal. |
| C5 | Cryptographic | Key management and rotation evidence | 0 | No key inventory, no rotation log, no custody record. |

**Subtotals:** governance 2.0 of 6, DevSecOps 3.0 of 6, cryptographic 1.0 of 3.
**Control Effectiveness Index: 6.0 / 15 = 40.0 percent.**

The index rose from 36.7 percent in Rev 3 **only because G3 moved from 0 to 0.5 when the asserted bypass could not be reproduced.** No control improved. Governance remains the weakest domain and cryptographic controls remain the weakest of all, because the estate describes post-quantum cryptography richly and implements none of it.

## 6. OSCAL diff and crosswalk integrity

**REAL.** Executed against the checked-out repository with the repository's own tooling.

```text
$ node scripts/validate_crosswalk.mjs
CROSSWALK VALID (18 regimes, catalog rev 1165)

$ node scripts/crosswalk_snapshot.mjs compliance/crosswalk.yaml /tmp/next.json
SNAPSHOT /tmp/next.json rev 1165 regimes 18

$ node scripts/oscal_diff.mjs prev.json next.json      # for HEAD~1, HEAD~5, HEAD~15, HEAD~40
Delta_OSCAL revision: 1165 -> 1165
OSCAL CONTROL SET UNCHANGED
exit 0
```

All four baselines report revision 1165 to 1165, unchanged, exit 0. The crosswalk has not drifted in at least 40 commits. That is the strongest positive control finding in this dossier, and it is confirmed rather than assumed.

**Two caveats.** An unchanged control set is not evidence that controls operate; section 5 scores operation separately. And the validator still cannot run from a clean checkout: `scripts/validate_crosswalk.mjs` imports `yaml` and `ajv`, no root manifest declares either, and this collection had to install them ad hoc before the validator would start. An unpinned, undeclared dependency installed at run time inside a trust gate is a supply-chain exposure of exactly the class the CRA addresses, and it means the gate's own dependency set has no SBOM.

## 7. Control assessment against EU standards

### 7.1 Governance

| Requirement | Instrument | Assessment |
|---|---|---|
| Management body approves and oversees cybersecurity risk measures | NIS2 Art. 20 | **PARTIAL.** Governance artefacts are extensive and scrupulous about labelling simulation. No named accountable individual, no approval record, no minutes. |
| ICT risk management framework with defined roles | DORA Art. 5, 6 | **PARTIAL.** Roles are written in fictional-programme language; a supervisor cannot identify a legal person accountable for a control. |
| Change management with independent challenge | DORA Art. 8, 9 | **NOT EFFECTIVE.** Zero required approvals, empty required-check list, 86 open pull requests, 77-day-old head. Change reaches main without independent challenge. |
| Record-keeping sufficient to reconstruct decisions | AI Act Art. 12, DORA Art. 12 | **PARTIAL.** The evidence bundle is designed correctly; the underlying directories are tracked in git, so a reader cannot distinguish an original record from a rewrite. |
| Quality management system | AI Act Art. 17 | **CLAIMED, NOT DEMONSTRATED.** The CI gate asserts `eu_ai_act_art17_qms_active: true` because a component file exists. File existence is not a QMS. |

### 7.2 DevSecOps

| Requirement | Instrument | Assessment |
|---|---|---|
| Vulnerability handling and disclosure | CRA Art. 13, 14; Annex I | **NOT EFFECTIVE.** 423 open advisories carried from Rev 3, 27 critical. Art. 14 has applied since 11 September 2026; there is no evidence of a single report to the ENISA single reporting platform and no documented 24-hour early-warning procedure. |
| SBOM | CRA Annex I, Art. 13 | **ABSENT.** No SBOM is produced or published, and the trust gate installs undeclared dependencies at run time. |
| Supply-chain security | NIS2 Art. 21(2)(d); CRA Annex I | **PARTIAL.** Action pinning is effectively complete. The application dependency tree is not: `gien-platform` shipped no lockfile until this collection added one (section 10.1). |
| Secure development lifecycle | NIS2 Art. 21(2)(e) | **PARTIAL.** 246 tests pass in a complete environment (242 as `main` stands, plus the four guards added in section 10.1), the crosswalk is deterministic, and the console raises no console errors on any of its 24 routes. No threat model, no secure-coding standard, no penetration-test record. |
| Incident handling and logging | DORA Art. 12; NIS2 Art. 23 | **NOT EVALUATED.** The WORM logger and Merkle DAG are simulation stubs that print success without contacting storage. That remains a fabricated-success hazard. |
| Operational resilience testing | DORA Art. 24 to 27 | **SIMULATED ONLY.** Drills exist as fixture narratives. |

### 7.3 Cryptographic controls

| Requirement | Instrument | Assessment |
|---|---|---|
| State-of-the-art encryption and cryptographic policy | NIS2 Art. 21(2)(h); Implementing Regulation (EU) 2024/2690 | **ABSENT.** No cryptographic policy document with approved algorithms, key sizes, lifetimes and owners. |
| Cryptographic inventory and migration plan | EU PQC roadmap, end-2026 milestone | **OVERDUE.** No CBOM, no migration register, no owner. The milestone passed two days ago in this record's own calendar. |
| Evidence durability and non-repudiation | eIDAS 2 | **ABSENT.** Hashes and labels exist; no qualified seal, timestamp or trust-service chain. |
| Post-quantum readiness | FIPS 203, 204, 205 as migration targets | **DOCUMENTED ONLY.** See section 8. |

## 8. PQC posture and the roadmap gap

**REAL.** Measured by search of the working tree, excluding generated documentation.

| Standard | Correct use | What this estate has |
|---|---|---|
| FIPS 203, ML-KEM | Key encapsulation, for establishing a shared secret. Not a signature scheme. | Named in blueprints. No key establishment code. |
| FIPS 204, ML-DSA | Digital signature. | Named as `ML-DSA-44/65/87` in documentation. The only code-shaped reference is a generator string that calls `oqs.Signature("Dilithium5")`, the round-3 identifier, and is never executed. |
| FIPS 205, SLH-DSA | Stateless hash-based signature. | Named in a blueprint artefact list. No implementation. |
| FN-DSA (Falcon) | A draft standard, not FIPS-approved. | Appears in architecture notes. A parallel session's open pull request corrects a label that called it FIPS 206; this dossier does not rely on that correction. |

**Gap against the roadmap, with dates.**

| Milestone | Due | Status at 2027-01-01 | Evidence |
|---|---|---|---|
| Cryptographic asset inventory (CBOM) | end 2026 | **Missed.** | No CBOM artefact exists. |
| Cryptographic governance and ownership | end 2026 | **Missed.** | No owner, no policy, no exception process. |
| Migration plan with sequencing | end 2026 | **Missed.** | No plan artefact; prose only. |
| High-risk systems migrated or hybridised | end 2030 | Not started. | No inventory exists to classify a system as high-risk. |
| Remaining systems migrated | 2035 | Not started. | Planning horizon only. |

The sequencing is the point. A CBOM is not paperwork that precedes engineering; it is the artefact that tells you which of your systems is high-risk and therefore which 2030 deadline applies. Without it, the 2030 and 2035 dates cannot even be assigned to a system.

## 9. RSI assurance posture

**REAL**, executed locally.

```text
$ python3 -m scripts.validate_rsi_package
[PASS] GIEN-RSI-01 schemas, fixtures, policy, registry, and anchor-readiness contract validated.
[INFO] Runtime enforcement was not assessed; no experiment was executed.
```

The validator is honest, and the honesty is the finding: the RSI package validates as *schemas, fixtures, policy, registry and anchor-readiness*, and it states in the same breath that runtime enforcement was not assessed and no experiment was executed. A supervisor must not read `[PASS]` as an assurance result.

| Claim the estate makes | What supports it | Status |
|---|---|---|
| RSI claim register is schema-valid | `scripts/rsi_claim_lifecycle.py`, validated by the package check | **VERIFIED** for schema conformance only. |
| Claims are lifecycle-gated before export | Claim-lifecycle module and its tests | **VERIFIED** as code behaviour, not as an operated process. |
| Experiments produce assurance evidence | No experiment has run | **NOT EVALUATED.** |
| Anchor readiness | Registry contract validated | **PARTIAL.** A contract is not an anchor. |

## 10. Required fixes and updates on main

### 10.1 Landed in this collection, with verification

| # | Change | Why it was required | Verification |
|---|---|---|---|
| 1 | Added `gien-platform/package-lock.json` (136 resolved packages) and changed `.github/workflows/gien-platform-ci.yml` from `npm install --no-fund --no-audit` to `npm ci --no-fund --no-audit` | The console had no lockfile, so every CI run and every sandbox start resolved `^` ranges afresh. Two runs of the same commit could build different dependency trees, and no dependency set was auditable, which is the CRA Annex I supply-chain expectation. | `npm ci` in a clean copy of `gien-platform`: 136 packages installed. `npm test`: 79 passed, 0 failed. `npm run build`: TypeScript clean, Vite bundle emitted. |
| 2 | Added `tests/test_eu_dossier_2027_004.py` | A dossier states arithmetic that a reader must be able to recompute. Without a guard, the CI table and the simulated composite drift away from the model that produced them, and the next revision quotes stale shares. | The guard recomputes `ci_posture(500, 90, 50, 8, 33)` and `composite(DEFAULT_WEIGHTS)` and asserts the dossier's own text matches, including all five shares and 15.0833. Full suite: 246 passed, of which 4 are the new guards. |

### 10.2 Required and not yet done

| Priority | Fix | Owner role | Due |
|---|---|---|---|
| P1 | Populate `required_status_checks` on the main-branch ruleset with the gates that must block a merge (`gien-trust-gates`, the platform CI build, the crosswalk validator), and set `required_approving_review_count` to at least 1. | Repository administrator | 2027-01-03 |
| P1 | Declare `psutil` in `requirements.txt` and `requirements-dev.txt` so a clean checkout can run the suite. Reproduced failure: `ModuleNotFoundError` at `omni_sentinel_cli.py:51`. | Platform owner | 2027-01-03 |
| P1 | Resolve or remove the labeler workflow. 33 startup failures per day, no job, no annotation, never successful in the last 30 runs. | Repository administrator | 2027-01-05 |
| P2 | Declare `yaml` and `ajv` in a root manifest with a committed lockfile, and replace the gate's ad hoc `npm install --no-save` with `npm ci`. | DevSecOps owner | 2027-01-10 |
| P2 | Produce the cryptographic asset inventory and the migration register required by the end-2026 roadmap milestone. | Security owner | 2027-01-31 |
| P2 | Generate and publish an SBOM for every shipped artefact, including the console build. | DevSecOps owner | 2027-01-31 |
| P2 | Write the 24-hour early-warning procedure for CRA Art. 14 and name the reporting role. | Legal and security | 2027-01-31 |
| P3 | Triage the 86-open pull request backlog: close or merge the three competing PQC envelope proposals into one specification. | Product owner | 2027-02-15 |
| P3 | Move evidence artefacts out of tracked directories into an append-only store, or mark them explicitly as non-evidence. | Security owner | 2027-02-28 |
| P3 | Remove the fabricated success path in the WORM logger, or label every such message as simulation in the output itself. | Platform owner | 2027-02-28 |

## 11. Templates

Each template is written to be filled in and retained, not summarised. Bracketed fields are mandatory.

### T1. CRA Art. 14 early warning, 24-hour notification

```text
Reporting entity: [legal name], [EU establishment], [contact]
Product: [name], [version], [CRA conformity route]
Vulnerability: [CVE or internal id], [CVSS vector and score]
Affected versions: [range]
Actively exploited: [yes/no], evidence: [source, timestamp]
Member States affected: [list]
Mitigation available: [yes/no], [link to advisory]
Early warning sent to ENISA single reporting platform: [UTC timestamp]
Follow-up (72 h) owner: [name, role]
```

### T2. Cryptographic asset inventory entry (CBOM row)

```text
asset_id: [stable identifier]
system: [system name, version, environment]
data_classification: [public/internal/confidential/restricted]
algorithm: [e.g. AES-256-GCM, RSA-2048, ML-KEM-768]
standard: [FIPS 197 / FIPS 203 / FIPS 204 / FIPS 205 / other]
implementation: [library, version, build digest]
key_lifetime: [issue and expiry policy]
owner: [name, role]
quantum_vulnerable: [yes/no]
migration_target: [algorithm, parameter set, hybrid composition]
target_date: [YYYY-MM-DD]
evidence_ref: [inventory export id, timestamp, digest]
```

### T3. PQC migration register row

```text
migration_id: [stable identifier]
asset_ids: [references to T2 rows]
risk_rank: [high / medium / low, with the rule version used]
protocol_constraint: [handshake size, certificate chain, message budget]
dependency: [vendor or library that must support the target algorithm]
interoperability_test: [peer, date, result]
rollback_plan: [how the hybrid is withdrawn]
milestone: [end-2030 high-risk / 2035 remaining]
status: [not started / hybrid in staging / hybrid in production / migrated]
owner: [name, role]
```

### T4. DORA register of information entry

```text
contract_ref: [identifier]
provider: [legal name, LEI, country]
service: [ICT service, critical or important function supported]
data_location: [processing and storage jurisdictions]
subcontracting: [chain, notified changes]
exit_plan: [documented, tested date]
art_30_contract_evidence: [reference, date]
last_reviewed: [YYYY-MM-DD], reviewer: [name, role]
```

### T5. RSI assurance claim record

```text
claim: [one sentence, falsifiable]
subject: [system, version, commit]
scope: [what is covered, what is excluded]
assertion_criteria: [testable predicate]
evidence_set: [ids, hashes, timestamps]
procedure: [what was executed, by whom, with which tool version]
assumptions: [list]
exclusions: [list]
status: [self-attested / automated test evidence / independently assured]
creator, reviewer: [names, roles]
valid_from, expires: [dates]
```

### T6. Statement of limitations to accompany any dossier

```text
Dossier: [id], window: [start to end]
Observed: [sources actually queried, with timestamps]
Not observed: [sources not queried this collection]
Simulated: [every fixture-backed figure and its fixture id]
Not evaluated: [controls that did not run]
Unknown: [questions no permitted source settled]
Independence: [who produced this, and who has not reviewed it]
```

## 12. Rollout plan

Dates are planning commitments for the estate, not regulatory deadlines, except where the instrument is named.

| Phase | Window | Deliverable | Gate to pass |
|---|---|---|---|
| 0. Make the gate real | 2027-01-03 to 2027-01-10 | Required status checks, minimum one approval, labeler resolved, `psutil` declared, root manifest with lockfile | A red required check blocks a merge, demonstrated on a throwaway branch |
| 1. Inventory | 2027-01-10 to 2027-01-31 | CBOM populated from T2, migration register opened from T3, SBOM published per artefact | Every production artefact has a CBOM row and an SBOM digest |
| 2. Governance | 2027-01-31 to 2027-03-31 | Named accountable owner, cryptographic policy, CRA Art. 14 procedure, DORA register populated from T4 | A supervisor can name the legal person accountable for each control |
| 3. Hybridisation | 2027-04-01 to 2027-12-31 | ML-KEM-768 hybrid key establishment and ML-DSA-65 signatures on evidence artefacts, with pinned implementations and interoperability tests | Verification succeeds on a second implementation; rollback rehearsed |
| 4. High-risk migration | 2028-01-01 to 2030-12-31 | Every high-risk system hybridised or migrated, per roadmap end-2030 | Independent review of the migration register against live configuration |
| 5. Remaining estate | 2031-01-01 to 2035-12-31 | Remaining systems migrated, legacy algorithms retired | No quantum-vulnerable algorithm remains in the CBOM |

## 13. Probing questions

These are written to be uncomfortable. Each one should produce an artefact, not a sentence.

### 13.1 Application and governance weaknesses

1. With `required_status_checks: []`, what mechanism prevented a broken commit from reaching `main` in the last 24 hours, and can you show it acting on a specific commit?
2. If the labeler workflow has never succeeded and produces no diagnostic, who decided it should keep running, and what does a red mark mean on a pull request today?
3. `require_code_owner_review: true` with zero required approvals: has a code-owner review ever blocked a merge, or is the setting decorative?
4. Which named individual is accountable under NIS2 Art. 20 for the next release, and where is their approval recorded?
5. The gate asserts a quality management system exists because a file exists. What evidence would change that assertion to a false one?
6. Three open pull requests implement the same PQC envelope. Which is the specification of record, and who has authority to reject the other two?
7. `vardata/` and `var/log/` are tracked in git and rewritten locally. How would a supervisor distinguish an original evidence record from a rewritten one?
8. The WORM logger prints a successful S3 commit with no credentials present. What stops that message from appearing in a regulator package?
9. What is the current cryptographic asset inventory count, and which system would fail first under a quantum adversary?
10. Which advisory among the 27 critical ones would you patch first, and what is the measured time from advisory publication to fix in the last quarter?

### 13.2 UX and presentation issues

1. A visitor following the repository URL reaches a page for a different project; the flagship route serves an unbuilt source shell. Who owns the front door?
2. The console labels every route as simulated, then presents gauges a reader can screenshot without the label. Is the label inside the exported image?
3. Two consoles in this estate carry different fixtures for the same indices (baseline 2026-10-26 in `gien-platform`, 2027-001 in `webapp`). Which one is the console of record?
4. On a phone, does the emergency-stop confirmation remain reachable without scrolling past a chart, and has that been tested with a screen reader?
5. When a figure is stale, does the console say "stale" in words, or only change a colour?
6. Can a reader reach the evidence behind any number on screen in one click, or must they leave the console?

### 13.3 Technical bottlenecks

1. What is the p95 time from push to a required check result, and which workflow dominates it?
2. `gien-trust-gates` ran 77 times in 24 hours. How much of that is change-driven rather than schedule-driven, and what does each run cost?
3. Why does a documentation-only commit trigger nine workflows at 41 runs each in the same window?
4. The crosswalk validator needs two packages that no manifest declares. What else in the trust path is installed at run time and unhashed?

## 14. Limitations and non-claims

**Not measured in this collection, and therefore not asserted.** Dependency advisories and secret-scanning alert counts (endpoints require authentication this session did not use; Rev 3's figures are carried and flagged). Deployment records. Repository event stream. EUR-Lex article text, which was not re-read; only identifier resolution was checked. The contents of pull request #449, which is a parallel session's artefact and not a source for this dossier.

**Tested and eliminated.** The labeler startup failure is not a YAML syntax error, not an unresolvable action reference, and not a missing job log; the run has zero jobs and the check suite has zero check runs.

**Not claimed.** No conformity assessment. No independent assurance. No legal opinion. No production control. No transmission to any regulator. No claim that the estate is compliant with any instrument in section 2. The simulated composite is not a measurement of anything.

**Independence.** This dossier was produced by an automated session working in the same repository it assesses. It has not been reviewed by a second party. Under the estate's own labels it is not **INDEPENDENTLY ASSURED** and must not be presented as such.

</content>
