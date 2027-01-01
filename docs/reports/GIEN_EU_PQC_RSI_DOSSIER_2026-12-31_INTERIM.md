# GIEN / Sentinel — EU Regulatory, Systemic-Risk, PQC and RSI Dossier

**Document ID:** GIEN-EU-SUP-DOSSIER-2026-12-31-INTERIM  
**Version:** 0.2 — interim internal engineering and governance review; post-cut-off remediation addendum  
**Issued:** 31 December 2026  
**Evidence window:** 30 December 2026 05:18 to 31 December 2026 05:18 Asia/Yangon  
**UTC window:** 29 December 2026 22:48 to 30 December 2026 22:48 UTC  
**Repository:** `OneFineStarstuff/OneFineStarstuff.github.io`  
**Branch basis:** `main` at `20a16f819ae09e18b3ea508c610add5c7c1393b5` (WP-220)  
**Classification:** Internal; simulated GIEN/Sentinel constructs are fictional.

> **Status and use limitation.** This is an interim, evidence-labelled supervisory preparation dossier. It is not a legal opinion, an EU AI Act technical file, a GDPR DPIA, a DORA register submitted to a competent authority, an independent audit, a conformity assessment, a certification, or a regulator filing. Legal applicability depends on the actual legal entity, services, model/system purpose, data flows, market placement, and supervisory classification. No such legal-entity or deployed-system scope determination was supplied. All GIEN/Sentinel indices and fabricated telemetry examples must remain explicitly marked as simulations.

## 1. Executive summary

### 1.1 Findings

The observed `main` head, `20a16f819ae09e18b3ea508c610add5c7c1393b5`, includes a draft RSI evidence-first package, the GIEN PQC WORM assurance profile, dossier 364, and a webapp fixture refresh. The repository already distinguishes many design documents from production controls, but its executable assurance inventory had drifted: the v2 PQC logger was described in some documents as implementing ML-DSA signatures and S3 Object Lock WORM retention even though the inspected implementation was an in-memory software test harness.

A targeted regression test reproduced a specific integrity flaw in the then-current v2 harness: after a batch had been signed, changing the separate retention metadata did not cause `verify_chain()` to fail. The verifier returned `VERIFIED`. A feature branch now binds the retention object into the local signed payload and verifier reconstruction, and the test has been updated to assert the corrected boundary. This branch work was created after the evidence window closed and is not evidence about the audited `main` snapshot.

The mainline OSCAL `cry-02` control is broader than that local test: it calls for dual Ed25519 + ML-DSA-65 signatures, SLH-DSA root anchoring, and ML-KEM key establishment for data in transit. The local harness does not implement those requirements, nor does it persist to Kafka or S3, enforce Object Lock, use HSM/KMS custody, or prove a production identity or trusted timestamp. A passing harness test therefore cannot satisfy the complete control.

The repository's latest mainline Actions snapshot returned 13/13 successful workflow runs, but the combined commit status also showed a Vercel deployment failure. This is a deployment-status signal, not a confirmed explanation of the failure: the available deployment log could not be retrieved, so the root cause is unknown. No live application telemetry stream, production audit feed, cloud object-lock receipt, or user-experience analytics feed was supplied.

### 1.2 Immediate engineering priorities

1. Keep the PQC test harness clearly labelled as local-only; bind retention metadata into its signed payload and prevent its test result from marking the full OSCAL hybrid/WORM control SATISFIED.
2. Reconcile the PQC assurance profile, runnable assurance table, shell runner, OSCAL evidence map, and Annex IV generator so that all describe the same bounded evidence claim.
3. Resolve the Vercel deployment failure through deployment-provider diagnostics; do not infer a source-code cause from a status label alone.
4. Prioritise the static-review findings in the separate `next-app/` demo: consent export/write identity and authorisation, chat endpoint authentication and limits, and enforcement of moderation blocks.
5. Keep RSI claims at specification / plan-only maturity until a preregistered, bounded study, provenance evidence, independent assurance, and explicit human release decision exist.

## 2. Evidence method, boundary and coverage

### 2.1 Evidence hierarchy

| Class | Evidence used | What it can support | What it cannot support |
|---|---|---|---|
| E1 — repository state | GitHub branch, commit, file, PR and diff metadata | Source inventory, branch state, commit range, documented controls | Runtime deployment, actual service operation, legal applicability |
| E2 — CI evidence | GitHub Actions workflow and job status | Whether the identified workflow run completed successfully | Production use, user outcomes, key custody, external storage enforcement |
| E3 — static code/document review | Source and tests in repository | Implementation-path observations and reproducible code-level gaps | Penetration-test conclusions or authenticated runtime findings |
| E4 — external authoritative texts | EUR-Lex, European Commission and NIST sources listed in §4 | Legal and technical criteria, subject to scope | Whether this repository or its operator falls within scope |
| E5 — operational telemetry | No production monitoring feed, application logs, cloud audit events, WORM readback, IAM events, or service trace export was supplied | Not available for this assessment | Measured systemic-risk, latency, availability, drift or security incident rates |

No telemetry values are invented to fill E5. Existing synthetic dashboard feeds and previously published GIEN dossier figures remain simulation data, not operational observations.

### 2.2 Audit window and source coverage

The 24-hour window is fixed at 29 December 2026 22:48 UTC through 30 December 2026 22:48 UTC. The repository activity observed in the window comprises five mainline commits after baseline `d028601989b4bd75e3b5a141d51c13e1d8b6488d`:

| Commit | Work item / purpose | Commit time (UTC) |
|---|---|---|
| `0b9849bc911e7f0b0a933f1ffb6666d5aa182e7a` | WP-217 — daily dossier 364 | 30 Dec 2026 09:34:55 |
| `737a7e11ccfde3fdc15b08510a2c38951918132f` | WP-218 — documentation lint terminology fix | 30 Dec 2026 12:44:06 |
| `b1e455308edde129e71995064dfda4c6d025ab9d` | WP-215 — RSI assurance and PQC WORM assurance profile | 30 Dec 2026 12:44:10 |
| `fa3bcac05dcca22d021df6aca1d9db6efc888d8e` | WP-204 — RSI evidence-first specification | 30 Dec 2026 12:44:32 |
| `20a16f819ae09e18b3ea508c610add5c7c1393b5` | WP-220 — webapp dossier/evidence fixture refresh | 30 Dec 2026 12:49:15 |

Across these five mainline commit snapshots, 66 Actions workflow-run instances were observed: 65 successful and one failed (98.48% successful; 1.52% failed). This is a count of workflow-run instances in the inspected snapshots, not an availability SLI, not a service-level objective, and not a sample of application traffic. The one observed lint failure was followed by a documentation correction. For the final mainline head, the retrieved Actions list contained 13/13 successful workflow runs. Separately, the commit's combined status included a failed Vercel deployment context. These are distinct evidence sources and must not be conflated.

The Vercel status was `failure`; the provider's deployment log was inaccessible in the available connector response. The report therefore records the failure as unresolved and does not infer whether it arose from build, quota, project configuration, or provider-side execution.

### 2.3 OSCAL diff result

The five-commit mainline comparison changed no files under the inspected source-catalog locations `governance_artifacts/oscal/` or `artifacts/oscal/`. Accordingly:

- **Source catalog file-path delta in this five-commit range:** 0 catalog files.
- **Semantic control-revision delta:** not independently computed. The repository's OSCAL diff script consumes normalized snapshots; an equivalent pair of complete, timestamped catalog snapshots was not available in the evidence set.
- **Crosswalk code changes:** documentation and evidence-map / dossier-generator logic are not the same thing as a control-catalog revision.
- **Previous dossier field `Delta_OSCAL = 0` / `rev1165`:** historical simulated or previously reported value only; not recomputed as a new live 24-hour metric.

The release workflow's crosswalk diff against the YAML compliance crosswalk is a separate validation path. It must not be represented as a complete semantic diff of every OSCAL catalog in the repository.

## 3. Repository, controls and simulated risk proxy

### 3.1 Observed status

| Domain | Observed evidence | Status for this review |
|---|---|---|
| RSI assurance | Taxonomy, controlled experiment plan, schema, evidence registry, external-anchor contract, threat model and report template are present | Specification and tooling; no executed pilot or independent assurance result evidenced |
| PQC evidence | Root logger uses a local HMAC demonstration; v2 uses local in-memory ML-DSA-65 software signing and a SHA-256 chain | Supporting software test only; no deployed hybrid PQC/WORM service evidenced |
| OSCAL | Catalogs, crosswalks, conformance checks, and Annex IV / DORA / NIST generators exist | Compliance-as-code artefact structure; not proof of institutional compliance |
| DevSecOps | Mainline Actions checks largely successful; final main Actions list 13/13 success | CI evidence only; Vercel deployment signal failed |
| Application privacy/security | Static-review document records consent IDOR/spoofing and chat endpoint authentication/limits issues in `next-app/` | Open findings in the recorded static review; not independently runtime-retested here |
| Main frontend | Canonical `gien-platform/` includes governance, compliance, provenance, risk and regulator-export pages | UI inventory only; no production telemetry or usability study supplied |

### 3.2 Simulated repository assurance-priority proxy

Because real systemic telemetry is unavailable, this dossier does **not** calculate `S_sys`, `G-SRI`, `C-SRI`, `p(doom)`, drift probability, model failure probability, or any other claim about real-world systemic harm. It uses one transparent, intentionally uncalibrated engineering-priority proxy so that the observed repository signals can be prioritised without pretending to measure a deployed system.

Define:

`SRI-RepoDemo = 100 × (0.20 F + 0.25 D + 0.30 P + 0.25 H)`

Where each input is bounded to [0,1]:

- `F = 1/66 = 0.01515`: one failed Actions run among the 66 workflow-run instances observed across the five mainline commit snapshots.
- `D = 1`: the final mainline commit carried a failed Vercel deployment status.
- `P = 1`: the local PQC test does not satisfy the full OSCAL `cry-02` hybrid-signature and WORM control.
- `H = 1`: three High static-review findings were recorded in `next-app/DASHBOARD_SECURITY_REVIEW.md` (DASH-01, DASH-02, DASH-03), divided by a review denominator of three High findings.

`SRI-RepoDemo = 100 × (0.00303 + 0.25 + 0.30 + 0.25) = 80.3 / 100`.

**Interpretation:** 80.3 is a synthetic repository assurance-priority score under the formula above. It is not calibrated, predictive, probabilistic, validated by GIEN, or comparable to a legal risk score. The deployment input is a binary status signal with unknown root cause; the static review is a source-document finding set, not a current runtime penetration test. The score should be retired once telemetry and reproducible risk-calibration evidence are available.

| Requested metric | Result | Reason |
|---|---|---|
| `SRI-RepoDemo` | **80.3 / 100 (simulated)** | Formula above; prioritisation aid only |
| `S_sys`, `G-SRI`, `C-SRI` | **Not computed** | No operational systemic-risk telemetry or validated metric model supplied |
| `p(doom)` | **Not computed** | No defensible probability model, empirical base rate, calibration or independent validation |
| `Δ_drift` | **Not computed** | No production model/data monitoring feed supplied |
| `Δ_OSCAL` | **0 source catalog files changed; semantic diff pending** | Five-commit comparison; full normalized snapshot comparison unavailable |

Do not copy the previous daily dossier's simulated metrics into this reporting window as if newly measured.

## 4. EU legal and official technical-source register

The legal instruments below are primary sources or official Commission/NIST sources. This is a relevance mapping, not an applicability determination for the repository owner.

| Instrument / source | Relevant provisions or content | Scope condition and GIEN/Sentinel implication |
|---|---|---|
| **Regulation (EU) 2024/1689 — AI Act**, current consolidated version listed by EUR-Lex as 27 July 2026; amended by Regulation (EU) 2026/1744 | Arts. 9 (risk management), 12 (automatic event logging), 13 (transparency), 14 (human oversight), 15 (accuracy, robustness and cybersecurity), Annex IV (technical documentation for relevant high-risk systems), and Art. 113 (application) | Apply only after identifying whether the actual product is an AI system under the Act, its intended purpose, provider/deployer/importer role, and any Art. 6 high-risk classification. Annex III high-risk systems are scheduled from 2 Dec 2027; Annex I product-safety high-risk systems from 2 Aug 2028. Speculative RSI research or a governance dashboard is not automatically a high-risk AI system or a GPAI model with systemic risk. |
| **Regulation (EU) 2026/1744 — Digital Omnibus on AI** | Amends AI Act timing; certain Art. 5 provisions listed in the amendment apply from 2 Dec 2026; synthetic-content marking transitional deadline is also specified for some pre-2 Aug 2026 systems | Dates must use the amended Art. 113, not an outdated unamended timetable. Check whether any Art. 5 amendment is relevant to the actual use case; do not infer applicability solely from a fictional platform label. |
| **Regulation (EU) 2022/2554 — DORA** | Arts. 5–6 (management responsibility and ICT-risk framework), 9 (protection and prevention), 11 (response/recovery), 28 (ICT third-party risk) | Applies to the defined financial entities in scope. For a covered financial entity, role segregation, documented ICT risk, continuous monitoring, resilience, secure data in transit/at rest/in use, testing, and ICT third-party oversight need entity-specific evidence. A repository register is not a DORA assessment. |
| **Regulation (EU) 2016/679 — GDPR** | Arts. 5 (processing principles), 24 (accountability), 25 (data protection by design/default), 32 (security of processing), 35 (DPIA) | Relevant where processing personal data within GDPR territorial/material scope. Consent-event endpoints and audit records require a documented lawful basis, purpose limitation, minimisation, access controls, retention schedule, security assessment, and DPIA screening. |
| **Directive (EU) 2022/2555 — NIS2** and **Commission Implementing Regulation (EU) 2024/2690** | NIS2 Arts. 20–21 (management-body approval/oversight and cybersecurity risk-management measures); 2024/2690 specifies technical/methodological requirements for covered categories | Applicability depends on the legal entity, sector, size thresholds, Annex I/II classification, national transposition and competent-authority scope. The implementing act is limited to the relevant entity categories; do not assume a small standalone dashboard project is covered. |
| **Commission Recommendation (EU) 2024/1101** and EU Coordinated Implementation Roadmap (June 2025) for PQC | Encourages Member States to plan and coordinate PQC transition. The Commission's current PQC policy page says Member States should start transitioning by end-2026 and prioritise high-risk use cases no later than end-2030 | This is a Commission Recommendation and roadmap, not a directly applicable blanket statutory deadline for every private software repository. It is nevertheless a strong planning signal for crypto inventory, migration readiness, and high-risk prioritisation. Validate national competent-authority and sector-specific instructions. |
| **Regulation (EU) 2024/2847 — Cyber Resilience Act (CRA)** | Art. 71: general application from 11 Dec 2027; Art. 14 reporting applies from 11 Sep 2026; Chapter IV applies from 11 June 2026 | Conditional on the entity placing a product with digital elements on the EU market and the product falling within the CRA scope/exceptions. A private website or an internal governance application is not automatically a CRA product; assess the actual distribution and product model. |
| **NIST FIPS 203 / 204 / 205** | ML-KEM for key encapsulation/key establishment; ML-DSA and SLH-DSA for digital signatures | Technical standards, not EU legislation. They provide authoritative algorithm specifications to inform PQC design. NIST identifies Falcon as selected for a future FIPS 206; it remains in development and should not be represented as a published FIPS standard. |
| **ISO/IEC 42001, ISO/IEC 27001/27005, NIST AI RMF, OSCAL** | Management-system, security-risk, AI-risk and machine-readable control/evidence structures | These are frameworks or technical artefacts, not substitutes for EU legal applicability analysis. OSCAL provides structured representation and exchange; an OSCAL-valid catalog is not an EU conformity assessment. |

### 4.1 Official source links

- [EUR-Lex — Regulation (EU) 2024/1689, AI Act, current consolidated text](https://eur-lex.europa.eu/legal-content/EN/ALL/?uri=CELEX:32024R1689)
- [EUR-Lex — Regulation (EU) 2026/1744, Digital Omnibus on AI](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:L_202601744)
- [EUR-Lex — Regulation (EU) 2022/2554, DORA](https://eur-lex.europa.eu/eli/reg/2022/2554/oj?uri=CELEX:32022R2554)
- [EUR-Lex — Regulation (EU) 2016/679, GDPR](https://eur-lex.europa.eu/eli/reg/2016/679)
- [EUR-Lex — Directive (EU) 2022/2555, NIS2](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng)
- [EUR-Lex — Commission Implementing Regulation (EU) 2024/2690](https://eur-lex.europa.eu/legal-content/EN/ALL/?uri=CELEX:32024R2690)
- [EUR-Lex — Commission Recommendation (EU) 2024/1101 on PQC](https://eur-lex.europa.eu/eli/reco/2024/1101/oj/eng)
- [European Commission — Coordinated PQC Roadmap (23 June 2025)](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
- [European Commission — Post-Quantum Cryptography policy page](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography)
- [EUR-Lex — Regulation (EU) 2024/2847, Cyber Resilience Act](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R2847)
- [NIST — PQC standardisation status](https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization)
- [NIST — FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST — FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST — FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)

## 5. Technical assurance assessment

### 5.1 PQC evidence and signature controls

| Control expectation | Main-branch evidence | Gap / required evidence |
|---|---|---|
| Algorithm role correctness | Catalog distinguishes ML-KEM transport and ML-DSA/SLH-DSA signatures | Keep KEM and signature roles separate in schemas, provider allow-lists, test vectors and documentation |
| Hybrid Ed25519 + ML-DSA signature | `cry-02` statement requires both | No hybrid envelope/signature implementation evidenced |
| SLH-DSA root anchoring | Specified in catalog/profile | No root signer, root verification, or external root registry evidenced |
| ML-KEM transport | Specified in catalog | No TLS/KEM negotiation or downgrade-resistant deployment evidence supplied |
| Retention metadata integrity | Mainline v2 code had an unbound retention dictionary; branch test reproduced the issue | Proposed branch binds metadata into local payload; CI/review pending at time of this report |
| Actual WORM persistence | No Kafka/S3 storage client or provider receipt in the inspected v2 harness | Need actual provider Object Lock configuration evidence, bucket versioning, retention receipts, read-after-write/readback verification, deny-delete tests, legal-hold proof, and independent audit |
| Key identity and custody | Ephemeral in-process key generation | Need KMS/HSM-backed keys, key identity binding, access policy, rotation/revocation records, validated implementation/module evidence and dual control |
| Evidence canonicalisation | Local deterministic JSON encoding is used | The branch-specific envelope spec uses RFC 8785 JCS; the local harness encoder is not a general JCS implementation. Add cross-language vectors and independent verifier testing |
| Timestamp trust | Local timestamp creation only | Need trusted time, source/accuracy, clock monitoring, timestamp token validation, and expiry/freshness policy |
| Merkle DAG | Local linked batch digests | Need a formally specified tree/DAG construction, inclusion proofs, root signing, chain anchoring and independent verifier |

**Required release gate:** a successful local unit test may contribute one software-test evidence item. It must not set the complete `cry-02` control to SATISFIED. The evidence map and Annex IV generator should require `satisfies_control=true` for a qualifying test and separately show local test status, production control status, and organisational evidence status.

### 5.2 RSI assurance

The current GIEN RSI package is a draft evidence architecture. It establishes a claim taxonomy and templates but does not demonstrate an executed experiment or validated self-improvement system.

| RSI assurance layer | Required dossier evidence | Current state evidenced |
|---|---|---|
| Claim and scope | Exact capability claim, model/system boundaries, prohibited activities, intended purpose | Draft taxonomy/specification |
| Experiment design | Preregistration, matched compute/data/tool budgets, baseline, hypotheses, stopping rules, test plan | Plan/schema/example materials exist; no executed run evidenced |
| Provenance | Input/model/code/configuration digests, dataset provenance, run manifest, time, environment, lineage | Registry and schema materials exist; no signed production evidence chain verified |
| Evaluation | Independent replicates, benchmark selection, regression and adversarial tests, uncertainty and negative results | Templates/plans only; no result evidence supplied |
| Containment and release | Human-controlled changes, immutable approval record, rollback, emergency stop, separation of duties | Specified as governance requirements; no live deployment verification supplied |
| External assurance | Independent reviewer identity/scope, procedures, findings, exceptions, evidence chain | Contract/template draft; no independent report supplied |

**RSI go/no-go rules:** no autonomous change to its own execution boundary, security policy, evidence validator, key-management configuration, release gate, or approval authority; no self-approval; no training or deployment promotion based only on self-generated evidence; no expansion from plan-only work without explicit human authorisation, defined evaluation scope, and rollback/stop procedures.

### 5.3 DevSecOps and application security

The repository has substantial CI coverage, but deployment and runtime assurance remain separate evidence planes. The Vercel failure should be investigated with deployment-provider logs, build output and environment configuration; no root cause was established in this review.

The existing static security review at `next-app/DASHBOARD_SECURITY_REVIEW.md` recorded the following items. The document describes a static review where an authenticated runtime was not available; these items are therefore backlog findings to reproduce and verify, not a new penetration-test report.

| Finding | Severity in existing review | Required remediation / acceptance test |
|---|---|---|
| DASH-01: consent export accepts arbitrary `userId` without ownership authorisation | High | Derive subject identity from authenticated session; enforce record-level authorisation; negative test for cross-user access |
| DASH-02: consent write trusts caller-supplied user/session identity | High | Bind subject and session to authenticated principal; reject client-supplied identity; validate lawful-basis event schema and tamper evidence |
| DASH-03: chat stream lacks authentication, input cap and request validation; GET path streams text | High | Require authentication/authorisation; POST-only generation; body/token/time/rate limits; schema validation and safe SSE encoding |
| DASH-04: risk score endpoint uses `Math.random()` mock data | Medium | Set `synthetic=true` in API contract; persistent DEMO banner; prohibit synthetic values from regulatory exports |
| DASH-05: moderation `block` decision is not enforced before streaming | Medium | Enforce block/revise/allow before release; tests prove blocked content is never emitted; audit decision without retaining unnecessary personal data |
| DASH-06: security headers, CSP, rate limits and structured route audit are missing | Medium | Add tested CSP/security headers, server-side rate controls, correlation IDs and structured audit events |
| DASH-07: consent hash chain is unsigned and previous-hash errors are swallowed | Low | Fail closed on chain-read failure; sign ledger roots/events with managed key; add independent verifier and tamper/reorder tests |
| DASH-08: edge intent route reads unvalidated, unbounded body | Low | Validate schema, require identity where appropriate, cap body size, enforce request timeout and return structured 4xx errors |

These findings concern `next-app/`, a demo application, and must not be misrepresented as a finding set against every page/API in canonical `gien-platform/`. Run a separate review of `gien-platform/` and its actual deployed routes before making a whole-platform security claim.

### 5.4 Governance mapping

| Framework | Mapping focus | Required evidence beyond repository prose |
|---|---|---|
| ISO/IEC 42001 | AIMS scope, leadership, roles, risk treatment, operational controls, evaluation, continual improvement | Approved policy, accountable owners, scope statement, risk register, audit records, management review, corrective-action trail |
| NIST AI RMF | GOVERN, MAP, MEASURE, MANAGE | Named owners, use-case inventory, impact/context assessment, documented measurement method, residual-risk decisions and monitored treatments |
| OSCAL | Machine-readable catalog/profile/assessment results and traceability | Correct versioned source catalog, resolved control references, evidence links, assessment results, provenance and independent verification |
| EU AI Act | Classification, provider/deployer role, risk management, logging, transparency, human oversight, robustness and technical documentation | Legal classification memo, system description, risk-management file, logs, technical documentation, human oversight procedures and conformity path, where applicable |
| DORA / NIS2 / GDPR | Conditional ICT, cyber and personal-data obligations | Applicability assessment, entity scope, controls, incidents, DPIA/security evidence and accountable governance |

A crosswalk is a navigation aid. It does not establish that a control is implemented, effective, or legally sufficient.

## 6. Prioritised remediation and rollout

### P0 — Correct evidence semantics and privacy/security control paths

| Action | Owner role | Acceptance criteria | Evidence |
|---|---|---|---|
| PQC retention binding | Cryptography engineer | Tampering with entries, chain link, signature bytes or retention metadata always fails verification; correct payload recomputation | Regression tests, independent verifier vector, CI run |
| Crosswalk honesty | Governance engineering | Local `cry-02` test reports a supporting local software check but cannot set complete hybrid/WORM control to SATISFIED | Crosswalk tests, Annex IV generator tests, rendered report diff |
| Consent export/write authorisation | Application security + privacy owner | Subject identity derived from trusted session; negative cross-tenant tests fail closed | Route tests, access-control matrix, audit samples |
| Chat endpoint protection | Application security | Authentication, validation, size/rate/time limits, safe POST-only generation and abuse tests | API tests and security logs |

### P1 — Build the missing PQC and evidence-service capabilities

- Complete a cryptographic asset inventory: algorithms, protocol versions, key types, signing/encryption purpose, certificates, dependencies, data sensitivity, retention duration, service owner and migration constraint.
- Define a versioned hybrid migration profile: classical/PQC negotiation, downgrade handling, certificate and envelope compatibility, key identifiers, algorithm deprecation and cryptographic agility. Use ML-KEM for key establishment and ML-DSA/SLH-DSA for signatures according to their standards.
- Implement managed signing service and key lifecycle with KMS/HSM or equivalent approved custody, two-person administration, revocation status, trusted time, identity binding and hardware-attestation validation.
- Implement persistent audit transport and archive. Require Kafka delivery/offset evidence if Kafka is selected; storage-side Object Lock configuration and retention readback evidence if S3 Object Lock is selected. Never label metadata in a Python object as WORM.
- Build an independent verification service for the envelope: strict schema parsing, RFC 8785 canonicalisation, digest binding, signature verification, key identity and trust chain, trusted-time validation, parent-lineage, retention state, freshness and revocation.
- Add a cross-language, published composition/signature test-vector corpus. Do not use the constrained sample vector as a general-purpose JCS implementation or FIPS known-answer test.

### P1 — RSI evidence maturity

- Preserve plan-only operation until a bounded experiment protocol, preregistration, matched-budget record, environment digest, evaluation baseline and stopping criteria are approved.
- Require a human reviewer independent of the experiment author to accept evidence quality and residual risk.
- Record both positive and negative results; store no secrets or private keys in the evidence registry.
- Keep all self-modification or model-promotion decisions outside the research harness and behind a separately governed human release gate.

### P2 — Reliability, UX and supervisory usability

- Separate observed, simulated, stale, missing and failed evidence states in every dashboard view and export.
- Add filterable traceability from regulation/article → applicability decision → control → test → evidence object → reviewer decision.
- Add accessible keyboard navigation, visible focus, semantic tables, screen-reader labels, chart alternatives and non-colour-only risk states.
- Make export reproducible: include source revision, generated-at time, data window, simulation marker, schema version, evidence freshness, missing-source list and a machine-readable manifest.
- Add request-level correlation IDs, p50/p95/p99 latency, error rate, queue lag, source freshness, dropped-event count and retry/dead-letter monitoring before presenting live risk telemetry.

### Suggested rollout

| Stage | Timebox after approval | Work | Exit gate |
|---|---|---|---|
| 0. Contain misleading claims | 0–2 weeks | Correct documentation, local harness labels, crosswalk qualification, regression tests | CI green; local test cannot satisfy full `cry-02`; no unqualified WORM claim |
| 1. Scope and inventory | 2–6 weeks | Legal applicability review; crypto asset inventory; data-flow and DPIA screening; service/route inventory | Signed scope/applicability decisions and named owners |
| 2. Verification foundation | 6–12 weeks | Evidence envelope, independent verifier, canonical vectors, trust/identity/time interface | Independent vectors and negative tests; verified key identity; audit trail |
| 3. Persistence and operations | 3–6 months | Durable event pipeline, object-lock provider, retention readback, recovery and incident exercises | Storage-side evidence, restore tests, deletion/retention negatives, monitoring SLOs |
| 4. PQC migration pilots | 6–12 months | Non-production hybrid interoperability pilot, inventory-based migration waves, rollback | Security review, interoperability tests, downgrade resistance, performance and operational acceptance |
| 5. RSI assurance pilot | Only after governance gate | Pre-registered bounded experiment with independent review | A2/A3 evidence, no policy self-approval, explicit human release decision |

These timeboxes are planning estimates, not mandated legal deadlines. Reconcile the PQC roadmap with the applicable Member State and sector regulator instructions.

## 7. Reusable implementation and assurance templates

### 7.1 PQC control acceptance record

| Field | Required value |
|---|---|
| Control ID / version | OSCAL control identifier and catalog revision |
| Legal/technical requirement | Exact source, article/paragraph, scope decision and interpretation owner |
| Cryptographic purpose | Signature, key establishment, encryption, hashing or timestamp |
| Algorithm/profile | Exact FIPS / RFC identifier, parameter set, hybrid mode and version |
| Implementation | Library/provider, version, module boundary, build digest and validation status |
| Key identity | Key ID, owner, provider reference, public-key fingerprint, activation/expiry/revocation |
| Storage/retention | Provider, Object Lock mode, retention-until, legal-hold, versioning and readback evidence |
| Negative tests | Tamper, replay, downgrade, wrong key, revoked key, timestamp failure, missing parent, expired retention |
| Assurance decision | PASS / FAIL / PARTIAL / PENDING-EVIDENCE; reviewer; date; rationale |
| Release authority | Human decision record; cryptographic evidence alone cannot authorize release |

### 7.2 Evidence provenance envelope (review checklist)

- Unique artifact ID, schema and canonicalisation version.
- Claim ID and exact control ID/revision.
- Issuer principal, workload identity and verified key identifier.
- Created-at, trusted timestamp source, valid-from / expires-at.
- Payload digest, signature algorithm and parameter set, signature bytes and verifier result.
- Parent evidence references and chain/Merkle inclusion proof.
- Storage object version, retention receipt and independent readback result.
- Test result with command, runner image, source commit, dependency lockfile digest and CI run URL.
- Evidence classification: `SIMULATED`, `LOCAL_TEST`, `INTEGRATION_TEST`, `PRODUCTION_OBSERVED`, or `INDEPENDENTLY_REVIEWED`.
- Explicit limitations and human acceptance record.

### 7.3 EU applicability worksheet

| Question | Evidence required | Decision owner |
|---|---|---|
| Is the system an AI system under the AI Act definition? | System architecture, intended purpose, autonomy/inference properties | Legal + product owner |
| What is the organisation's AI Act role? | Supply/placing-on-market/putting-into-service/deployment arrangements | Legal |
| Does Art. 6 high-risk classification apply? | Intended purpose and Annex I/III mapping; any exclusions/derogations | Legal + product safety |
| Is the entity a DORA financial entity? | Legal entity and service classification under DORA | Compliance/legal |
| Is the entity in NIS2 Annex I/II and within national rules? | Sector, size, national designation and transposition | Legal + security |
| Does GDPR apply to the personal-data processing? | Data flow, data subject, establishment/targeting, purpose and lawful basis | DPO/privacy |
| Is the product a CRA product with digital elements placed on EU market? | Product/distribution/deployment model and CRA scope/exclusion | Product counsel |
| Which competent authority and national roadmap apply? | Member State, licence, sector and supervisory relationship | Legal/compliance |

### 7.4 Risk-register row template

`Risk ID | Asset/use case | Threat/scenario | Legal applicability | Impact | Likelihood/evidence | Inherent risk | Existing control | Evidence reference | Residual risk | Owner | Due date | Review date | Decision`

## 8. Probing questions for product, UX and engineering prioritisation

These are questions to answer with repository/runtime evidence, not assumptions.

### 8.1 Privacy, identity and access
1. Does every consent export/write request derive the subject identifier from an authenticated server-side session rather than a request query/body field?
2. Which roles can access evidence, export reports, change control status, or approve a release? Are these permissions enforced server-side and tested against cross-tenant access?
3. Which personal-data fields enter prompts, logs, evidence envelopes, telemetry and exports? What are the lawful basis, purpose, retention period and deletion/subject-rights path for each?
4. Does a failed audit-ledger read stop a new chain from being created, or could it silently continue with a missing previous hash?

### 8.2 AI safety, risk and evidence quality
5. Can a synthetic score ever reach a board/supervisory export without a persistent `SIMULATED` marker?
6. Are moderation `block` and `revise` outcomes enforced before output is streamed, and do regression tests prove blocked content is never emitted?
7. Can a user see why an evidence item is PARTIAL or PENDING, which test passed, what requirement remains uncovered, and when the evidence expires?
8. Can the evidence service reject an envelope whose signature is cryptographically valid but whose issuer is unauthorised, whose key is revoked, whose timestamp is untrusted, or whose parent/retention evidence is missing?

### 8.3 UX, accessibility and performance
9. Can a regulator complete the main workflows using keyboard only and a screen reader? Are tables, charts, focus order, headings, contrast, and non-colour status labels tested?
10. Which dashboard tasks take longest: finding a control, tracing a claim, comparing evidence, understanding a gap, exporting a report, or responding to an alert? Is there task-completion evidence?
11. What are p50/p95/p99 latency, timeout, error and drop rates for each page/API/export? Which calls dominate the latency budget: query, evidence resolution, cryptographic verification, chart rendering or report generation?
12. What happens when a source becomes stale, the verification service is unavailable, a CI run is missing, or an external evidence anchor cannot be read? Does the interface fail closed and explain the recovery path?

### 8.4 Architecture and operations
13. Which repository path is the canonical production frontend, and which paths are legacy/demo artefacts? Are build/deploy pipelines explicitly scoped so the wrong app cannot be deployed?
14. Does every production deployment have an immutable artifact digest, SBOM, provenance attestation, vulnerability scan, rollback record and approval trail?
15. Are live telemetry source contracts, data owners, freshness SLAs, schema versioning, deduplication and clock-skew policies defined?
16. What is the authoritative source for a control status: CI, runtime monitor, external provider receipt, manual evidence or a human decision? Is this precedence rule explicit?
17. Has the deployed build been exercised with the exact production configuration and dependencies, or are tests limited to repository runners?
18. Which items in the existing `next-app/DASHBOARD_SECURITY_REVIEW.md` have been reproduced, fixed, independently retested and closed? Which findings remain open?

## 9. Decisions and release gates

1. Do not mark the full OSCAL `cry-02` control satisfied on the strength of the local ML-DSA-65 test harness.
2. Do not claim WORM retention until storage-side retention configuration and independent readback evidence exist.
3. Do not claim an RSI run, model improvement, independent assurance or release approval without the associated run manifest and reviewer evidence.
4. Do not mark the overall EU regulatory position compliant until the legal entity, intended purpose, market, role and applicability determinations are documented by accountable legal/compliance owners.
5. Keep the main branch as the release source; merge the PQC fixes/report only after relevant CI checks pass and human review is complete. The branch changes after the 30 Dec 22:48 UTC evidence cut-off are recorded as follow-up remediation, not retroactive evidence for the audit window.

**Prepared for:** GIEN / Sentinel internal architecture, engineering, security, privacy and governance review  
**Programme status:** Fictional GIEN/Sentinel research and demonstrator context; operational claims remain evidence-gated  
**Approval:** Pending accountable engineering, legal/compliance, privacy and independent-assurance review


## 10. Post-cut-off remediation addendum — 31 December 2026

This section records follow-up engineering work after the fixed evidence window above. It does not change the historical repository, deployment or telemetry findings for that window.

### 10.1 Latest branch snapshot

- Draft PR: [#441 — Fix PQC retention metadata integrity and update EU assurance dossier](https://github.com/OneFineStarstuff/OneFineStarstuff.github.io/pull/441)
- Branch: `fix/pqc-retention-integrity-dossier-2026-12-31`
- Latest inspected head: `d3b1a700c62b838ac2c14a3dc1221b5e43376bb5`
- Base / audited main head: `20a16f819ae09e18b3ea508c610add5c7c1393b5`
- PR state: open, draft, mergeable, not merged; 12 changed files.
- `main` remains unchanged at the audited head.

### 10.2 Additional assurance-report correction

The Annex IV generator now uses a dedicated `section_evidence_status()` helper that applies the same evidence gate as the shared crosswalk engine: every mapped control must have qualifying passing evidence before a section can be marked `SATISFIED`. A passing subset remains `PARTIAL`; organisational-only or absent evidence remains `PENDING-EVIDENCE`. The emitted integrity statement now describes this exact rule.

Four additional regression cases were added to `tests/test_pqc_crosswalk_status.py` to exercise Annex IV status outcomes: incomplete mapped evidence, the local PQC supporting test, complete qualifying evidence, and organisational-only evidence. Together with the four existing shared-crosswalk cases, the file now contains eight status tests. These tests are committed but their latest workflow execution is still pending; no pass is claimed.

### 10.3 Latest CI and deployment snapshot

At head `d3b1a700c62b838ac2c14a3dc1221b5e43376bb5`:

| Signal | Observed state | Interpretation |
|---|---|---|
| Python CI | Queued | No result yet |
| Runnable Assurance | Queued | No result yet |
| Governance Artifact Validation | Queued | No result yet |
| Governance Docs Lint | Pending | No result yet |
| Lint Code Base | Queued | No result yet |
| Sentinel Governance Gates / gien-trust-gates | Queued | No result yet |
| Vercel preview | Success | Branch preview deployment succeeded |
| Netlify deployment | Failure | Failure status persists; root cause not obtained |
| AccessLint, pre-commit.ci, CommitCheck | Success | These checks do not replace the pending test matrix |

The pull-request labeler workflow also reported `startup_failure`; no job log was available to establish a cause. The labeler action reference is SHA-pinned, so the earlier suspicion that it failed merely because of a floating action tag is not substantiated.

### 10.4 Release decision

PR #441 remains draft and unmerged. Do not promote it to `main` until the substantive validation workflows finish successfully, the Netlify failure has been understood or explicitly waived by the release owner, and the code/documentation changes receive human review. The branch-only remediation is not evidence of production WORM, deployed hybrid PQC, independent RSI assurance, or legal compliance.
