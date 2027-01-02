<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier — GIEN-EU-2027-001 Rev 2 (window 2026-12-31 09:00 UTC to 2027-01-01 09:00 UTC)</title>
<abstract>Daily regulator-ready dossier for the current GIEN/Sentinel application, revised after live collection of repository, CI, deployment and EU legal sources. It separates REAL, verifiable observations (git history, GitHub Actions runs, deployment statuses, live HTTP probes, EUR-Lex and European Commission pages) from SIMULATED governance fixtures (systemic-risk indices, compliance matrix, drills). It reports the real OSCAL crosswalk diff (rev 1165 to 1165, 18 regimes, unchanged, exit 0), a deterministic simulated composite index, the PQC and RSI assurance posture with honest implementation boundaries, templates, prioritized recommendations and a phased rollout plan, plus probing questions on weaknesses, UX and bottlenecks. Nothing here is legal advice, a conformity assessment or evidence of a production control.</abstract>
<content>

# GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier

| Field | Value |
|---|---|
| Dossier ID | GIEN-EU-2027-001, Revision 2 |
| Evaluation window | 2026-12-31 09:00 UTC -> 2027-01-01 09:00 UTC |
| Evidence collection | 2027-01-01, approximately 09:20-09:55 UTC |
| Repository | `OneFineStarstuff/OneFineStarstuff.github.io`, branch `main` at `c714e916c6a4b791fe1d390e10e4ff857823229f` |
| Status | FICTIONAL GOVERNANCE SIMULATION for all GIEN/Sentinel metrics; REAL observations for repository, CI, deployment and EU legal sources |
| Supersedes | Revision 1 of this file (which stated that live GitHub Actions and site evidence could not be retrieved; that limitation no longer applies) |
| Classification | Public supervisory demonstration; not legal advice, not a conformity assessment, not a filing |

## 1. Executive result

**What is real.** The repository is a static GIEN/Sentinel assurance demonstration, not a production PQC, RSI or live-system registry. In the window, 33 commits landed on `main` (37 files changed, +4282/-247), including merged PR #444 (dossier 365) and PR #441 (PQC retention-integrity fix and the first EU dossier). The real OSCAL crosswalk diff is unchanged: revision 1165 to 1165, 18 regimes, exit 0. GitHub Pages deployed `main` successfully. **Vercel Production failed its deployment checks on the same commit** while Preview succeeded, and the live Vercel page differs from the repository source, so the public app is serving an older build. Of 100 workflow runs created in the window, 65 ended `action_required` (almost all awaiting approval, not failing) and 13 succeeded; the 17 failures cluster on one intermediate branch commit.

**What is simulated.** All GIEN/Sentinel indices (G-SRI 21.6, S_sys 0.133, C-SRI 12.0 and others), the compliance matrix statuses, TEE/zkML readings, drills and Merkle roots are sealed fixtures from `GIEN-DOSSIER-2026-365`. The simulated composite derived in section 6 is arithmetic over those fixtures and is labelled as such. These values must never be presented to a regulator as telemetry.

**What this revision changed on the branch.** Stale hard-coded dashboard numbers from dossier 364 were replaced with fixture-driven values and provenance lines; the regime count is now derived from data (18, not 17); the two static pages gained a prominent simulated-data notice; NIST and ISO rows are no longer labelled "statutory"; ICGC/GASO is marked fictional; exports derive names and provenance from the fixture; an RSI claim-lifecycle validator and tests were added and wired into the RSI package validation; CI installs now use `npm ci` where a lockfile exists; and the branch was brought to super-linter cleanliness (black, isort, flake8, mypy, htmlhint, textlint) after the first CI lint run failed. Details and verification in section 9.

## 2. Authoritative EU legal and standards register

Primary texts were checked against EUR-Lex and European Commission pages on 2027-01-01. Application dates below are from the official texts or official pages; they are summarised for orientation and must be rechecked against the current consolidated text, delegated acts and national implementing law before any filing.

| Instrument | Official source | Status and dates verified | Relevance to this app |
|---|---|---|---|
| Regulation (EU) 2024/1689, AI Act | https://eur-lex.europa.eu/eli/reg/2024/1689/oj | In force; amended by Regulation (EU) 2026/1744 | Risk management, technical documentation, logging, human oversight, accuracy, robustness, cybersecurity, post-market monitoring |
| Regulation (EU) 2026/1744, Digital Omnibus on AI | https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng | Adopted 8 July 2026; in force 27 July 2026 | High-risk Annex III rules apply from 2 Dec 2027; Annex I embedded products from 2 Aug 2028; new prohibitions (non-consensual intimate material, CSAM) and Art. 50(2) transition from 2 Dec 2026 |
| Regulation (EU) 2022/2554, DORA | https://eur-lex.europa.eu/eli/reg/2022/2554/oj | Applies from 17 January 2025 | ICT risk, incident reporting, resilience testing, third-party ICT risk, audit evidence |
| Directive (EU) 2022/2555, NIS2 | https://eur-lex.europa.eu/eli/dir/2022/2555/oj | In force; national transposition | Risk, incident, supply-chain, vulnerability and reporting controls for in-scope entities |
| Regulation (EU) 2024/2847, Cyber Resilience Act | https://eur-lex.europa.eu/eli/reg/2024/2847/oj | Applies from 11 December 2027; Art. 14 reporting from 11 September 2026; Chapter IV from 11 June 2026 | Secure-by-design lifecycle, vulnerability handling, SBOM/CBOM, incident reporting, support period |
| Regulation (EU) 2016/679, GDPR | https://eur-lex.europa.eu/eli/reg/2016/679/oj | In force | Lawfulness, minimisation, retention, security of processing (Art. 32), automated decisions (Art. 22), DPIA (Art. 35) |
| Regulation (EU) 2024/1183 (eIDAS 2) and Regulation (EU) 910/2014 | https://eur-lex.europa.eu/eli/reg/2024/1183/oj ; https://eur-lex.europa.eu/eli/reg/2014/910/oj | In force | Trust services, wallet and cryptographic transition dependencies; the app asserts no qualified or notified status |

Official EU implementation context and PQC guidance:

- European Commission, post-quantum cryptography policy page (updated 22 December 2026): https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography
- European Commission, "A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography", published 23 June 2025: https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography . It is a non-binding roadmap addressed to Member States, not a directly binding instrument on a private app, and is used here as a benchmark.
- Roadmap milestones: by **31 December 2026** national roadmaps and cryptographic inventories, with planning or pilots initiated for high- and medium-risk use cases; by **31 December 2030** high-risk transition complete (confidentiality needed for 10 years or more), medium-risk planning/pilots complete, quantum-safe software and firmware upgrades enabled by default; by **31 December 2035** medium-risk transition complete and low-risk as feasible.
- ENISA, post-quantum cryptography current state and quantum mitigation: https://www.enisa.europa.eu/publications/post-quantum-cryptography-current-state-and-quantum-mitigation
- European Commission, quantum technologies: https://digital-strategy.ec.europa.eu/en/policies/quantum-technologies
- NIST PQC project and standards: https://csrc.nist.gov/projects/post-quantum-cryptography (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA; NIST IR 8547 transition guidance)

**Milestone observation.** The first EU roadmap date (31 December 2026) has just passed. For this app the practical consequence is not a legal deadline but a benchmark: there is still no cryptographic bill of materials or inventory of TLS, token, signing and certificate dependencies. Producing one is recommendation P0-2.

## 3. Real 24-hour repository, CI and deployment evidence

All values in this section come from GitHub API reads, local git on the clone, and live HTTP probes made in the collection window. They are not fixtures.

### 3.1 Repository

| Item | Observation |
|---|---|
| Window base | `f6c3169`, committed 2026-12-31 08:33:12 UTC (before the window opened) |
| `main` HEAD | `c714e916c6a4b791fe1d390e10e4ff857823229f`, committed 2027-01-01 03:46:03 UTC, signature verified |
| Commits | 33 commits in `f6c3169..c714e916` (8 on first-parent history); 9 commits carry committer dates inside the window, from `3d7dc54` at 2026-12-31 09:21:54 UTC to `c714e91` at 2027-01-01 03:46:03 UTC |
| Change size | 37 files changed, +4282 / -247 |
| Merged PRs | #444 (dossier 365, merged 2026-12-31 09:21:55 UTC); #441 (PQC retention integrity, dashboard XSS sinks, webapp lockfile, EU dossier, merged 2027-01-01 03:46:04 UTC) |
| Open PRs not merged | #431 PQC/RSI specifications (conflicting), #435 PQC signed evidence envelope contract (conflicting); #438 and #440 superseded |
| Branch protection | Ruleset 3073436 on `main`: pull request required, linear history, signed commits, code-owner review, last-push approval, thread resolution, CodeQL (high and above), code quality, Copilot review, code coverage; required status-check list is empty; admin role is a bypass actor |

Notable changes in the window: `governance_artifacts/kafka/pqc_worm_logger_v2.py` now binds retention metadata into the signed payload and detects retention tampering (still an in-memory ML-DSA-65 software test harness, not a WORM store); `tests/test_pqc_crosswalk_status.py` added so a mapped control only reports passing when all mapped controls pass; several OSCAL generator scripts changed status logic; `webapp/package-lock.json` was materialised (about 3,000 lines); the RAG dashboard source page closed several HTML injection sinks; dossier 365 fixtures were added to the webapp.

### 3.2 CI runs and check-runs

Workflow runs created in the window (100 runs returned):

| Conclusion | Runs | Share |
|---|---:|---:|
| `action_required` | 65 | 65.0% |
| `failure` | 17 | 17.0% |
| `success` | 13 | 13.0% |
| `cancelled` | 4 | 4.0% |
| `startup_failure` | 1 | 1.0% |

`action_required` means the run is waiting for approval, not that a check failed. The 15 workflow names affected include `gien-trust-gates`, `Sentinel Governance Gates`, `Runnable Assurance (Sentinel v2.4)`, `Governance Artifact Validation`, `Governance Artifacts Validate`, `Governance Docs Lint`, `Python CI`, `Lint Code Base`, `Docker Image CI`, `Build and Push Docker Image`, `Jekyll site CI` and others. The 17 failures cluster at 03:45:14-03:45:16 UTC on the intermediate branch commit `d8293ac7`, immediately before PR #441 merged; `Pull Request Labeler` recorded the single `startup_failure`. Successes include the PR #441 checks, code scanning AI findings on PR #441, the push on `main`, and Pages build and deployment.

On `main` HEAD `c714e916`, check-runs show 10 success, 1 neutral and 1 `action_required` (Debricked vulnerability analysis).

A concrete, reproducible CI failure surfaced while verifying this revision: the Python CI job on PR #445 failed one test, `tests/test_gien_evidence_boundaries.py::test_readme_points_to_canonical_18_december_dossier_and_corrigendum`, because the README advanced to dossier 365 in `f6c3169` while the test still pinned `GIEN_Daily_Dossier_2026-12-30.md`. The same assertion fails on unmodified `main`. It is fixed in this revision (row 13 in section 8). This is the kind of stale hard-coded expectation the new label tests are meant to catch earlier.

**Interpretation.** The large `action_required` share is a governance bottleneck, not a code defect: 65 of 100 runs never executed. On a public repository with many workflows, each push or PR from a non-maintainer or fork can park every workflow at an approval prompt. For a supervisory evidence trail this means most "gates" produced no result at all in the window. Recommendation P0-3.

### 3.3 Deployments and live surfaces

| Surface | Observation |
|---|---|
| GitHub Pages deployment 8998769817 | success at 2027-01-01 03:46:42 UTC for `c714e916` |
| Vercel Production deployment 8998763835 | **failure** at 2027-01-01 03:46:12 UTC for `c714e916`: "Checks for Deployment have failed" |
| Vercel Preview deployment 8998755376 | success for `d8293ac7` |
| GitHub Pages live page | HTTP 200; byte-identical to repository `index.html` at collection time; title "RAG System - Executive Governance & Status Report"; no fictional or simulated label; HSTS present; no CSP header and no CSP meta; no other security headers observed |
| Vercel live page | HTTP 200; title "RAG Agentic AI - Executive Governance Command Center"; served HTML hash differs from repository `rag-agentic-dashboard/public/index.html`, so the live page is older than `main`; CSP is delivered only as a meta tag and allows `'unsafe-inline'` in `script-src`; no fictional or simulated label; HSTS with preload |

**Deployment divergence.** Three candidates exist for "the current app": the root `index.html` served by GitHub Pages, `rag-agentic-dashboard/public/index.html` (which the Vercel live page no longer matches), and the React/Vite console in `webapp/`. They present different titles, metrics and disclaimers. Until one is named canonical, a regulator cannot tell which surface is being supervised. Recommendation P0-1.

## 4. Real OSCAL crosswalk diff

Computed with the repository's own tools on the window base and on `main`: `node scripts/crosswalk_snapshot.mjs` over `compliance/crosswalk.yaml` at `f6c3169` and at `c714e916`, then `node scripts/oscal_diff.mjs`.

| Item | Result |
|---|---|
| Base snapshot | rev 1165, 18 regimes |
| Head snapshot | rev 1165, 18 regimes |
| Diff output | `Delta_OSCAL revision: 1165 -> 1165`, `OSCAL CONTROL SET UNCHANGED` |
| Exit code | 0 |
| Snapshot JSON | byte-identical between base and head |
| JSON artefacts | no catalog or assessment-results JSON changed in the window; only generator Python under `governance_artifacts/oscal/` changed (status logic) |

**Reading.** Delta_OSCAL is genuinely zero for this window. That is a real, reproducible result, and it is also a limit: the crosswalk is a static YAML control map. The diff shows the map did not move; it does not show that any control was tested against a live system. Separately, the dossier text and the webapp said "17 regimes" while the crosswalk and `webapp/src/data/regimes.ts` hold 18; the UI now counts from data.

## 5. Simulated systemic-risk indices (fixtures, not telemetry)

Values are from the sealed fixture `GIEN-DOSSIER-2026-365` (`GIEN_Daily_Dossier_2026-12-31.md`, window 2026-12-30 09:00 UTC to 2026-12-31 09:00 UTC). The current window has no new sealed dossier; these are the latest fixtures.

| Index | Simulated value | Delta | Fixture band | Evidence status |
|---|---:|---:|---|---|
| S_sys | 0.133 | -0.001 | GREEN | Fixture only |
| G-SRI | 21.6 | -0.1 | GREEN | Fixture only (76th improving of last 77) |
| C-SRI | 12.0 | -0.1 | GREEN | Fixture only |
| G-SRI-VII | 24.2 | -0.1 | GREEN | Fixture only |
| A-SRI | 15.2 | -0.1 | GREEN | Fixture only |
| P-SRI | 10.5 | -0.1 | GREEN | Fixture only |
| CGR-I | 15.0 | -0.1 | GREEN | Fixture only |
| CCR-I | 13.6 | -0.1 | GREEN | Fixture only |
| p(doom) / p(doom)_kernel | 0.05% / 0.05% | HELD | GREEN | Not a probability; fixture floor |
| Delta_drift | 0.0 sigma | 0.0 sigma | GREEN | Fixture only |
| Delta_OSCAL | +0 controls (rev 1165) | nominal | GREEN | Supported by the real diff in section 4 |

## 6. Simulated composite and CI posture (computed, deterministic)

`scripts/eu_dossier_risk_model.py` takes the six risk sub-indices from the fixture and computes an equal-weight mean with explicit, reviewer-replaceable weights. It reads no clock, no network and no randomness; the same inputs always give the same output. It is arithmetic over fixtures, not a supervisory measure.

| Quantity | Value | Note |
|---|---:|---|
| Simulated EU supervisory composite | **15.0833** | Mean of C-SRI 12.0, G-SRI-VII 24.2, A-SRI 15.2, P-SRI 10.5, CGR-I 15.0, CCR-I 13.6; delta -0.1 |
| Simulated band | GREEN | Rule: composite below 20.0 (analyst-chosen; not calibrated) |
| CI success share in window | 13.0% | 13 of 100 runs (real) |
| CI awaiting approval share | 65.0% | 65 of 100 runs (real) |
| CI failure share | 17.0% | 17 of 100 runs (real, clustered on `d8293ac7`) |

The composite is deliberately boring: it exists so the dossier's headline number is reproducible and separable from the fixture values. If a reviewer changes the weights, the number changes and the weights are printed alongside it.

## 7. Governance, DevSecOps and cryptographic control assessment against EU standards

Each row states what the repository actually contains, what the EU instrument expects of an in-scope entity, and the gap. "Not in scope" is never assumed; scope depends on the operator's role, which this dossier cannot determine.

| Area | EU reference | Observed in the app | Assessment and gap |
|---|---|---|---|
| AI governance and technical documentation | AI Act Arts. 9-15, 17, 22, 35, 51, 72, Annex IV; as amended by (EU) 2026/1744 | Fictional control domains 01-10, OSCAL catalog and crosswalk, dossier template, simulated Annex IV generator | Demonstration artefacts only. No real system description, intended purpose, risk classification, logging design or post-market monitoring plan. High-risk dates moved to 2 Dec 2027 / 2 Aug 2028; the documentation should not be built on the old dates |
| ICT risk and operational resilience | DORA (EU) 2022/2554, applied since 17 Jan 2025 | No ICT risk register, incident classification, resilience test programme or third-party register for this app; `generate_dora_ict_register.py` produces a simulated artefact | Gap. For any in-scope financial entity using such a tool, DORA Art. 5-14 and the register of information would apply to the app as ICT asset or third-party arrangement |
| Supply chain and vulnerability handling | CRA (EU) 2024/2847 Art. 13-14, Annex I; NIS2 Art. 21-23 | Dependabot, CodeQL, Debricked (currently `action_required`), npm lockfile now committed, pinned Actions SHAs | Partial. No SBOM or CBOM published, no coordinated vulnerability disclosure policy, no support-period statement; reporting duties began 11 Sep 2026 for in-scope manufacturers |
| Secure development and CI integrity | CRA Annex I; NIS2 Art. 21(2)(e) | `gien-trust-gates` (determinism scan, crosswalk validation, OSCAL diff, same-run build consistency, Playwright), RSI validation workflow; now `npm ci` | Real but narrow. 65 of 100 runs never executed; e2e runs `npm install` for Playwright itself; branch protection lists no required status checks |
| Privacy and data protection | GDPR Arts. 5, 25, 32, 35 | Static pages only; no user accounts, analytics or personal data observed; simulated PETs claims | Low data footprint today. Any future telemetry, login or live mode needs a DPIA and retention rules before launch |
| Identity, signatures and trust services | eIDAS (EU) 910/2014; eIDAS 2 (EU) 2024/1183 | Simulated ML-DSA-87, Falcon-1024 and SLH-DSA signatures in fixtures | No qualified trust service, no real keys. Fixture signatures are placeholders |
| Post-quantum cryptography | NIST FIPS 203/204/205, NIST IR 8547; EU PQC roadmap 2025 | `pqc_worm_logger_v2.py`: in-memory ML-DSA-65 harness with signed retention metadata; specs cite FIPS 204/205 | Honest boundary: no Kafka, S3, Object Lock, HSM, KMS, trusted timestamps, hybrid Ed25519+ML-DSA, SLH-DSA anchoring or ML-KEM. PR #441 closed a real integrity gap in the harness. No crypto inventory, no hybrid key identifiers, no agility plan |
| RSI assurance | EU AI Act Art. 9, 15, 72 by analogy; NIST AI RMF Manage; ISO/IEC 42001 | RSI governance policy, experiment protocol and schema, evidence registry, anchor contract, assurance spec Draft v0.2; new claim-lifecycle validator with 18 tests | Process artefacts and a pure validator. No pilot, no production register, no independent A3 assurance, no automated revocation at source |
| Transparency of public claims | AI Act Art. 50 (transparency); general consumer-protection duties | Both static pages lacked any fictional or simulated notice; the React console has a classification banner and watermarks | Fixed on the branch for the two static pages; the live Vercel page stays unlabelled until redeployed |

### 7.1 PQC assurance posture and recommendations

Observed code versus target, unchanged in substance by this revision:

- **What exists and is real:** a local Python logger that signs an in-memory hash chain with ML-DSA-65 and, since PR #441, binds retention metadata into the signed payload so tampering with retention fields is detected. Tests cover the tamper path. The assurance profile (`GIEN_PQC_WORM_Assurance_Profile_2026-12-29.md`, Draft v0.2) states its own limits honestly.
- **What does not exist:** durable WORM storage, Object Lock or legal hold, Kafka transport, cloud KMS or HSM custody, dual control, trusted timestamps, hybrid classical plus PQC signatures, SLH-DSA root anchoring, ML-KEM key establishment, key rotation and revocation automation, cross-jurisdiction replication, independent verification.
- **Standards alignment:** algorithms named in specs (ML-DSA-65/87, SLH-DSA, ML-KEM) match FIPS 204, 205 and 203. Falcon-1024 appears in fixtures; its standardisation status should be confirmed before any production claim. Under the EU roadmap benchmark, an audit-evidence archive with a multi-year retention obligation is a high-risk use case, which points to a 2030 transition date for confidentiality and a "harvest now, decrypt later" exposure for any long-lived signed evidence created today.
- **Recommended sequence:** (1) crypto inventory/CBOM; (2) classify each use by data shelf-life into high/medium/low risk; (3) crypto-agile key identifiers and algorithm negotiation; (4) hybrid signatures on the evidence chain; (5) KMS/HSM custody with dual control; (6) WORM storage with Object Lock and independent verifier; (7) SLH-DSA root anchoring and ML-KEM for transport; (8) rotation, revocation and incident drills.

### 7.2 RSI assurance posture and what changed

- **Existing:** claim classes A1-A3, readiness levels E0-E4, independence rules, lapse/refresh table, evidence-registry hash chain, external-anchor contract, threat model and blank assurance template. All are draft and explicitly fictional.
- **Gap found in review:** the spec required every claim to carry an expiry date and lapse condition, but no code checked expiry, withdrawal or supersession.
- **Added in this revision:** `scripts/rsi_claim_lifecycle.py` validates a claim register at an explicit `as_of` timestamp. It enforces required fields; class ceilings (A1 to E0, A2 to E1, A3 to E2-E4); independence of owner, reviewer and approver, including an independent reviewer for A3; clock expiry that overrides a declared-active status; terminal statuses applied from `status_changed_at` so a historical `as_of` sees the claim as it stood then; mandatory reason and timestamp for withdrawn or superseded claims; known, acyclic `superseded_by` references; typed enum guards so malformed arrays or objects produce validation errors instead of exceptions; `invalid` effective status for unrecognised declared statuses; a fail-closed `rejected` effective status for any claim that fails another rule (for example an A1 claim at E4) or whose ID appears twice in the register, so a validation failure or duplicate ID can never be cited; and a citable set that requires `illustrative_only: false` as well as effective status `active`. It reads no wall clock. `docs/rsi/examples/claim_register.json` is an illustrative register with one active, one lapsed and one withdrawn claim, and none of its claims is citable. Eighteen unit tests cover it. The package validator now runs it at a fixed reference time, and the RSI workflow's `test_*rsi*.py` pattern runs the tests.
- **Still missing:** any automation that revokes claims at source when a model, harness or threshold changes (rule R10 is process-only); a real register; independent A3 assurance; production sealing.

## 8. What changed on the main branch (this revision)

All edits are on branch `fix/eu-dossier-2027-01-01-r2-labeling-and-rsi-claim-lifecycle`, proposed to `main` by pull request.

| # | File(s) | Change | Why |
|---|---|---|---|
| 1 | `index.html`, `rag-agentic-dashboard/public/index.html` | Prominent "FICTIONAL GOVERNANCE SIMULATION - SIMULATED DATA, NOT EVIDENCE" notice with `role="note"` at the top of both pages | Live pages presented fictional programmes and compliance tags with no notice |
| 2 | `webapp/src/data/dossier-2026-365.ts`, `webapp/src/types/gien.ts` | Added `DOSSIER_365_HEADLINES` and `DOSSIER_365_PROVENANCE` (source file, dossier ID, window, synthetic flag) | Dashboard showed dossier-364 numbers hard-coded in the page |
| 3 | `webapp/src/pages/Dashboard.tsx` | Cards render from the fixture with a provenance line; warning strip; regime count from `REGIMES.length` | Removes stale 75th/45th/Stage C day 63/DI 0.952/17-regime strings |
| 4 | `webapp/src/pages/Compliance.tsx`, `webapp/src/components/ComplianceMatrixTable.tsx`, `webapp/src/pages/BriefingViewer.tsx`, `webapp/src/App.tsx` | Count from data (18); statuses labelled "validated (fixture)"; paragraph no longer asserts live validation; Kind column shown | Static table claimed "OSCAL JSON: validated" and "17 regimes" |
| 5 | `webapp/src/data/regimes.ts` | `standard` kind for NIST AI RMF and ISO/IEC 42001; ICGC/GASO re-labelled `fictional-treaty`; `REGIME_DATA_NOTICE`; simulated-fixture header | Voluntary frameworks were typed "statutory"; a fictional instrument was typed "treaty" |
| 6 | `webapp/src/lib/export.ts` | Export names and provenance derived from the dossier fixture; "(SIMULATED)" in titles; fixture window and status in metadata | Filenames were literals and metadata lacked the window |
| 7 | `scripts/rsi_claim_lifecycle.py`, `docs/rsi/examples/claim_register.json`, `tests/test_rsi_claim_lifecycle.py`, `scripts/validate_rsi_package.py` | Claim-lifecycle validator, illustrative register, 18 tests, package validation hook | Turns the spec's expiry and lapse rules into a checkable control |
| 8 | `GIEN_RSI_Assurance_Specification_2026-12-29.md` | Draft v0.2: new section 7.1 rules R1-R10, implementation boundary, revision row | Records what is machine-checked and what is process-only |
| 9 | `scripts/reproducible-build.sh` | `npm ci` when `webapp/package-lock.json` exists (previously `npm install`) | Lockfile existed but installs ignored it. Workflow edits to `gien-trust-gates.yml` (e2e `npm ci`) and `rsi-artifact-validation.yml` (path trigger for `scripts/rsi_claim_lifecycle.py`) are prepared but could not be pushed: the connector's GitHub App token lacks the `workflows` permission, so they are pending a manual edit or a token with that scope. The existing RSI workflow test pattern `test_*rsi*.py` already picks up the new tests once triggered |
| 10 | `tests/e2e/watermark.spec.ts`, `tests/test_eu_dossier_labels.py`, `tests/test_eu_dossier_risk_model.py` | Browser assertions for the provenance line and 18-regime heading; static label regression tests; risk-model tests | Prevent silent regression to hard-coded or unlabelled values |
| 11 | `scripts/eu_dossier_risk_model.py` | Deterministic simulated composite and CI posture calculator | Makes the headline simulated number reproducible |
| 12 | `GIEN_Daily_Dossier_EU_Compliance_2027-01-01.md` | This revision 2 | Corrects the earlier "evidence unavailable" statements with real data |
| 13 | `tests/test_gien_evidence_boundaries.py` | README pin updated from the superseded `GIEN_Daily_Dossier_2026-12-30.md` to the current canonical `GIEN_Daily_Dossier_2026-12-31.md` | Python CI was failing on this assertion on `main` itself (README advanced in `f6c3169`, test pin was not updated); confirmed in the PR #445 Python CI job log (231 passed, 1 failed) |

Local verification on the branch: `npm run build` in `webapp/` succeeds; `python -m scripts.validate_rsi_package --root . --json` reports `passed` with no errors; RSI suite (`unittest discover -s tests -p 'test_*rsi*.py'`) 54 tests pass, 18 of them the new claim-lifecycle tests; EU dossier label tests 6 pass; risk-model tests 9 pass; the full Python suite (`pytest tests --ignore=tests/e2e`, after installing `psutil`) 242 passed; super-linter's Python and HTML linters (black, isort, flake8, mypy, htmlhint) pass locally on the changed files and the `Lint Code Base` check passed on the branch head; OSCAL diff exit 0. Browser e2e was not run locally (no Playwright browser installed in this environment); it runs in `gien-trust-gates`.

## 9. Templates

### T1. AI Act technical-documentation index (Annex IV-style skeleton)

| Section | Minimum content | Evidence link |
|---|---|---|
| 1 General description | Intended purpose, provider, version, interactions, hardware, UI | Release tag and digest |
| 2 Detailed description | Architecture, model and data provenance, training or retrieval sources, human oversight design | SBOM/CBOM digest |
| 3 Monitoring, functioning and control | Accuracy, robustness, cybersecurity, logging, fail-safes, drift thresholds | Test report IDs |
| 4 Risk management | Foreseeable risks, mitigations, residual risk, red-team results | Risk register rows |
| 5 Changes | Changelog and impact assessment per release | Commit range and PR |
| 6 Standards applied | Harmonised standards or alternatives, deviations | Conformity route |
| 7 EU declaration | Signed declaration reference (when applicable) | Filing ID |
| 8 Post-market monitoring | Plan, feedback loop, incident route | Monitoring record |

### T2. DORA register and incident entry (minimal fields)

`arrangement_id | service | provider (legal entity, LEI, country) | function supported | criticality | data location | subcontracting chain | exit plan | audit rights | last test date | incident id | detection time | classification | reporting clock start | root cause | remediation owner | closure evidence`

### T3. PQC cryptographic inventory row (CBOM-style)

`asset_id | component | algorithm (e.g. ECDSA P-256, RSA-2048, ML-DSA-65) | key size | protocol or format | where the key lives (HSM, KMS, file, browser) | data shelf-life (years) | EU roadmap risk class (high/medium/low) | migration target date | hybrid status | crypto-agile key id | owner | evidence link`

Suggested first rows for this app: TLS certificates on the Pages and Vercel hosts; GitHub Actions OIDC and token signing; npm registry integrity; ML-DSA-65 harness keys (test only); any future JWT or session signing for the webapp.

### T4. RSI claim record (matches the validator)

`claim_id | statement (one falsifiable sentence) | claim_class (A1/A2/A3) | readiness_level (E0-E4) | owner_role | reviewer_role | approver_role | issued_at | expires_at | lapse_condition | status (active/lapsed/withdrawn/superseded) | status_reason (if terminal) | status_changed_at (if terminal) | superseded_by (if superseded) | scope | illustrative_only`

### T5. Supervisory submission cover sheet

`submission_id | dossier ID and revision | window (UTC) | repository commit and signature status | OSCAL crosswalk rev and diff result | data classification (REAL / SIMULATED / MIXED, per section) | known limitations | open incidents | contact role | date`

## 10. Prioritized recommendations

| ID | Priority | Recommendation | Success test |
|---|---|---|---|
| P0-1 | Now | Name one canonical app surface and retire or redirect the others; fix the Vercel Production deployment failure or take the deployment off the release path | One URL, one title, one notice; deployment status green on `main` |
| P0-2 | Now | Produce a cryptographic inventory (T3) and classify each use by data shelf-life against the EU roadmap classes | Inventory with owner and target date for every key and algorithm |
| P0-3 | Now | Clear the `action_required` backlog: reduce workflow count, enable auto-approval for trusted actors, or restrict workflows to `main` and PRs that need them | More than 80% of runs in a window reach a conclusion |
| P0-4 | Now | Add required status checks to the `main` ruleset and require review from someone other than the author; stop relying on admin bypass | `main` cannot merge without green gates |
| P1-1 | 30 days | Publish SBOM and CBOM artefacts per release; add a dependency-review and secret-scanning gate | Artefacts attached to release; gate required |
| P1-2 | 30 days | Replace fixture-only claim status with a generated register checked at a fixed reference time in CI; add expiry reminders | Register builds from one source; expired claims fail the gate |
| P1-3 | 30 days | Add security headers to the static hosts (CSP without `'unsafe-inline'`, `X-Content-Type-Options`, `Referrer-Policy`, frame ancestors) | Header scan passes on both hosts |
| P1-4 | 60 days | Wire the claim-lifecycle validator to a real event source (model, harness or threshold change marks affected claims lapsed) | Automated lapse on a simulated change event |
| P1-5 | 60 days | Make export provenance include a content digest and the generating commit; test PDF text extraction for the watermark | Exported file carries commit, window, digest |
| P2-1 | 90-180 days | Hybrid signatures (classical plus ML-DSA) on the evidence chain with crypto-agile key identifiers and KMS custody | Tamper and rotation tests pass in a managed key store |
| P2-2 | 180-365 days | Durable WORM storage with Object Lock, independent verifier and trusted timestamps; SLH-DSA root anchoring; ML-KEM for transport | Independent verifier reproduces roots; retention policy enforced |
| P2-3 | 365-730 days | Independent A3 assurance of the PQC and RSI controls; disaster-recovery and key-compromise drills | A3 report with scope, method and limitations |

## 11. Rollout plan

| Phase | Window | PQC | RSI assurance | Governance and DevSecOps | Exit criteria |
|---|---|---|---|---|---|
| 0 Contain | 0-30 days | Inventory, shelf-life classification, TLS and token map | Freeze fixture claims as illustrative; publish register rules | One canonical app; clear approval backlog; required checks; notices live | Inventory signed off; one URL; CI pass rate above 80% |
| 1 Evidence | 30-60 days | CBOM in CI; crypto-agility design | Generated claim register; expiry in CI; automated lapse on change events | SBOM, headers, digest-bound exports, dependency review | Gate fails on expired claim or stale evidence |
| 2 Hybrid | 60-180 days | Hybrid signatures on evidence chain; KMS custody; rotation drills | A2 evidence for harness integrity; reviewer independence recorded | DPIA if any personal data appears; incident route | Rotation and compromise drills pass |
| 3 PQC pilots | 180-365 days | ML-DSA-87 and SLH-DSA root anchoring; ML-KEM transport; Falcon only if standard and module status confirmed | First A3 engagement; E2 claims with replication | DORA-style resilience test if in scope; CRA support-period statement | Independent verifier reproduces roots; A3 report issued |
| 4 Assurance | 365-730 days | Production WORM, cross-jurisdiction replication, annual re-evaluation | E3-E4 where evidence supports; regulator mapping reviewed | Supervisory submission package dry run | External assurance scoped to a stated boundary |

Alignment note: the EU roadmap's high-risk transition date is 31 December 2030. Phase 3 ending within 365 days and Phase 4 within 730 days puts the app ahead of that benchmark if the phases are actually completed; the dates are targets, not commitments made here.

## 12. Probing questions to prioritize improvements

### 12.1 App weaknesses

1. Which of the three surfaces is the product? What would a regulator be told to open? (Tests whether deployment divergence is a release-process defect or an unowned page.)
2. Which displayed status was produced by running something in the last 24 hours, and which is a literal in a data file? (Separates real controls from fixture text.)
3. If the fixture files were deleted, what would the console show? (Tests whether the UI can distinguish "no data" from "GREEN".)
4. Can every GREEN band be traced to a signed, time-bounded artefact digest, and what happens when that artefact expires? (Tests evidence binding and freshness.)
5. Which claims in the console are A1 self-attestation, and which are A2 or A3? Is that visible to a supervisor? (Tests claim-class honesty.)
6. Does the app have a "live mode" that could turn on without fresh inputs, and what stops it? (Tests the missing freshness gate.)
7. Who can approve a workflow run, and why did 65 of 100 runs wait? (Tests whether gates are real or decorative.)
8. What is the blast radius if the Vercel project is compromised or misconfigured? Does anything on the Pages site depend on it? (Tests third-party risk under DORA/CRA.)

### 12.2 UX issues

1. On a phone, does the simulated-data notice remain visible before the first metric, or is it pushed below the fold? (Tests whether the label survives the layout people actually use.)
2. Does a supervisor role see enough to decide, or only "bands and outcomes" with no way to ask for evidence? (Tests whether role-gating helps or hides.)
3. When a user exports a PDF, can a single page be mistaken for a real filing once separated from the file? Is the watermark readable when printed in grayscale?
4. Are fixture values, live values and draft claims visually distinct at a glance, or does colour alone carry the meaning? (Tests colour-blind and print safety.)
5. Does the dashboard tell the user which dossier window the numbers belong to without opening a drawer?
6. Is "TOP SECRET // SUPERVISORY EYES ONLY" appropriate on a public demo, and does it conflict with the fictional-simulation message? (Two strong labels can cancel each other.)
7. When a claim lapses, does the UI show it as history rather than as active assurance?
8. Can a first-time visitor tell in five seconds that this is a simulation and not a product for sale?

### 12.3 Technical bottlenecks

1. Why does Vercel Production fail checks on `main` while Preview passes? Is it a build command, Node version, memory or project-setting mismatch?
2. Why does the live Vercel HTML differ from the repository source, and what deploys it? (A manual CLI deploy or an old project link would explain the drift.)
3. How many workflows run on every push, and which of them can be consolidated or path-filtered to cut approval noise?
4. The e2e job installs Playwright with `npm install --no-save`; does the floating resolution make runs non-reproducible? Should Playwright be pinned in the lockfile?
5. `reproducible-build.sh` checks two builds in one job; it does not compare across machines or Node patch versions. What would cross-machine reproducibility require?
6. Does `tsc` strictness cover the data fixtures, or can a stale string in a `.ts` fixture still type-check as `string`? (Consider literal types or generated fixtures.)
7. What is the largest bundle chunk, and does the lazy jsPDF import keep it off the first paint on mobile?
8. How would the console behave if GitHub API or the Pages host were unavailable: cached last-good data, or an empty screen?

## 13. Evidence provenance and limitations

- **Real:** git history and diffstat on the clone; GitHub API data for PRs, ruleset, workflow runs, check-runs and deployments; live HTTP probes of both public hosts (status, headers, title, byte comparison with repository files); EUR-Lex and European Commission pages via search; the OSCAL snapshot and diff executed locally; local build and Python test runs on the branch.
- **Simulated:** every GIEN/Sentinel index, band, TEE, zkML, drill, Merkle root, signature and compliance status; the composite in section 6; the RSI example claims.
- **Not determined:** the legal scope of any operator (which decides whether AI Act, DORA, NIS2, CRA or GDPR duties attach); the cause of the Vercel Production failure; the provenance of the live Vercel build; whether Falcon-1024 will be standardised; the content of national PQC roadmaps due by 31 December 2026.
- **Changed since collection:** this revision edits `index.html` and `rag-agentic-dashboard/public/index.html`, so after merge the Pages and Vercel builds will differ from the hashes recorded in section 3.3. The Vercel Production failure will persist until its cause is fixed.
- **Timestamps:** git committer dates are recorded in the repository's local timezone (+06:30); all times in this dossier are converted to UTC.

## 14. Document control

| Version | Date | Change |
|---|---|---|
| 1.0 | 2027-01-01 | Initial EU dossier: legal pointers, fixture table, first recommendations; stated that live Actions and site evidence were unavailable |
| 2.0 | 2027-01-01 | Replaced unavailable statements with live repository, CI and deployment evidence; added real OSCAL diff, deterministic simulated composite, EU roadmap and AI Omnibus dates, PQC/RSI gap assessment, templates T1-T5, prioritized recommendations, rollout plan, probing questions, and the branch changes in section 8 |

*Fictional governance simulation for all GIEN and Sentinel content; real observations for repository, CI, deployment and EU legal sources. Not legal advice, not a conformity assessment, not evidence of a production control.*
</content>
