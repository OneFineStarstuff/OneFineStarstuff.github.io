# GIEN-RSI-01 — Provider Selection and Adapter Acceptance Specification (WP-208)

> **FICTIONAL GOVERNANCE SIMULATION.** GIEN and Omni-Sentinel are project constructs. This document defines a proposed procurement and engineering decision process. It is not a provider selection, production implementation, independent assurance, legal opinion, certification, or regulatory approval. All thresholds below are project-proposed decision criteria, not thresholds mandated by ISO/IEC 42001, NIST AI RMF, or GDPR.

## 1. Decision status and scope

**Current decision: NOT SELECTED.** No storage/anchor provider, signing service, trusted-time authority, retention service, or OIDC issuer has been chosen. No vendor is ranked or recommended by this work package.

WP-208 converts the WP-207 external chain-head contract into a controlled provider-selection and adapter-acceptance process. It covers external evidence anchoring for the GIEN-RSI-01 registry. It does not select an experiment data source, define the enterprise-wide identity provider, or authorize a production release.

The selection decision must be based on evidence about the complete control chain—not a product feature checklist. A provider's marketing statement, UI label, or contract term is not proof that immutability, independent custody, trusted time, or read-back verification works in the target configuration.

## 2. Decision principles

1. **Hard gates before scoring.** A candidate that fails any mandatory gate is ineligible; a high weighted score cannot compensate for a failed gate.
2. **Evidence before assertion.** Every scored capability must cite a dated artifact, test result, contract clause, or independent attestation.
3. **Separate administrative domains.** The registry writer, signing authority, anchor administrator, and independent verifier must not collapse into one identity or one unrestricted administrative boundary.
4. **No trust in self-reported state.** The verifier must independently retrieve and validate the exact stored object version and its retention evidence.
5. **Fail closed for promotion.** An unverified, unavailable, stale, conflicting, or quarantined anchor must not satisfy a promotion gate.
6. **Portability and exit are design requirements.** Evidence must remain verifiable after provider migration or service termination.
7. **Minimize anchored information.** Anchor digests and pseudonymous references; do not anchor raw prompts, datasets, model weights, credentials, or direct personal identifiers.
8. **Separate evidence from authorization.** A successful adapter conformance run does not authorize deployment, expand RSI autonomy, or release model changes.

## 3. Mandatory eligibility gates

The decision owner records each gate as `PASS`, `FAIL`, or `NOT_EVIDENCED`, with evidence references and reviewer. Only `PASS` qualifies a candidate for weighted scoring. `FAIL` and `NOT_EVIDENCED` both block selection.

| Gate | Mandatory condition | Minimum evidence |
|---|---|---|
| G-01 — Legal, privacy, and residency | Data locations, subprocessors, processing roles, transfer paths, retention purpose, deletion/hold conflicts, and applicable contractual obligations are acceptable for the intended deployment. | Legal/privacy review; data-flow and location map; contract/DPA review where applicable; retention and deletion analysis. |
| G-02 — Independent custody | The anchor is administered in a separately governed account/tenant boundary. The registry writer cannot administer retention, change trust roots, or erase prior anchors. | Account/tenant architecture; role and permission exports; demonstrated denial tests; named independent control owner. |
| G-03 — Enforceable retention | Provider-enforced retention/version controls can be configured and independently inspected for the required objects and period. A label or UI badge alone is insufficient. | Configuration evidence; provider API read-back; object-version identifiers; deletion/overwrite denial test; retention-mode and expiry evidence. |
| G-04 — Workload identity | Workload identity is short-lived, audience-restricted, least-privilege, and separately attributable. OIDC federation is the intended pattern, but issuer and mappings remain unselected. | Trust configuration; issuer/subject/audience/scope mapping; token-expiry and wrong-audience negative tests; audit records. No bearer tokens are placed in receipts. |
| G-05 — Signing-key custody | Signing keys are managed outside the repository, inaccessible to research agents, and covered by documented access, versioning, rotation, revocation, and recovery controls. | Key-management architecture; non-exportability evidence where supported; signing policy; rotation/revocation test evidence; signer audit trail. |
| G-06 — Trusted time | The implementation provides independently verifiable timestamp evidence. A local application clock or provider-created display timestamp alone is insufficient. | Timestamp trust policy, validation roots, test vectors, successful and negative validation results, outage behavior. |
| G-07 — Independent read-back | An identity outside the writer/anchor-administrator path can retrieve the exact object version and independently verify statement digest, signature, timestamp, retention, and receipt. | Separate verifier identity; read-back trace; verification report; authorization-denial tests for inappropriate identities. |
| G-08 — Monotonicity and fork safety | The adapter detects stale heads, rollback, conflicting same-sequence digests, and forks. It supports idempotent retries for an identical sequence and digest without overwriting prior evidence. | Concurrency tests; expected-head/compare-and-set behavior; idempotency evidence; fork and rollback quarantine records. |
| G-09 — Security and auditability | Encryption in transit and at rest, scoped authorization, administrative audit logs, vulnerability response, and incident notification are demonstrable and contractually supportable. | Security architecture; audit samples; independent assurance material; incident and vulnerability-response commitments. |
| G-10 — Portability and exit | Statements, receipts, object-version metadata, trust references, and verification artifacts can be exported in documented formats and re-verified without the provider's proprietary UI. | Export demonstration; format documentation; independent offline verification exercise; exit and deletion plan. |

**Gate interpretation:** G-01 requires context-specific legal and privacy review. This specification does not determine a lawful basis, decide whether a DPIA is required, or resolve retention-versus-erasure obligations. A cryptographic digest may remain personal data where it can be linked to an identifiable person; hashing is not an automatic anonymization measure.

## 4. Weighted candidate scorecard

Only candidates passing all ten mandatory gates are scored. The weights are a proposed internal procurement model and may be changed only before candidate evaluation begins.

| Scoring domain | Weight | Assessment focus |
|---|---:|---|
| Administrative separation and custody | 25 | Independence of writer, signer, anchor administrator, and verifier; boundary clarity; least-privilege controls. |
| Retention and evidence durability | 20 | Enforceable retention, object versioning, deletion/overwrite protection, independent proof, and legal-hold behavior. |
| Identity and cryptographic controls | 15 | Workload identity, key custody, signature validation, key rotation/revocation, crypto-agility, and auditability. |
| Protocol integrity and independent verification | 15 | Canonical statement support, exact read-back, monotonic sequence, idempotency, fork detection, and receipt portability. |
| Operational resilience and recovery | 10 | Availability, bounded retries, outage behavior, backup/restore, incident response, and supportability. |
| Privacy, residency, and contractual assurance | 10 | Data minimization, locations, subprocessors, contractual commitments, access transparency, and privacy review findings. |
| Portability and exit | 5 | Complete export, provider-independent verification, transition support, and deletion evidence. |
| **Total** | **100** | |

### Rating scale

Rate each domain from 0 to 5 and cite supporting evidence:

- **0 — Absent or failed:** capability is unavailable, contradicted, or fails a test.
- **1 — Asserted:** supplier statement or marketing material only.
- **2 — Documented:** current technical documentation or contract language exists, but target-configuration behavior has not been demonstrated.
- **3 — Demonstrated:** repeatable proof-of-concept tests pass in an isolated environment; limitations are recorded.
- **4 — Independently examined:** relevant controls and test evidence have been examined by a qualified party independent of the implementation team.
- **5 — Operationally evidenced:** independent examination plus successful recovery, rotation, failure, and portability exercises in a representative operating environment.

Evidence grade must be recorded separately from the numeric rating:

- **E0:** no evidence;
- **E1:** supplier assertion;
- **E2:** official technical documentation or contract;
- **E3:** observed configuration/test output;
- **E4:** independent assurance or witnessed examination.

A rating above 2 requires E3 or E4 evidence. A rating of 5 requires E4 evidence and representative operational exercises. Missing evidence is not scored as a presumed pass.

### Calculation and decision threshold

For domain (i), let (w_i) be its weight and (r_i) its rating:

[
\text{Weighted score} = \sum_i w_i \times \frac{r_i}{5}
]

The maximum is 100. The proposed project threshold is **80/100**, with no domain below **3/5**, all ten mandatory gates at `PASS`, and no unresolved critical finding. These are internal decision thresholds only. They do not establish legal compliance, security certification, or product suitability.

A selection record must include the candidate set, evaluation date, scorecard version, individual reviewer ratings, evidence references, conflicts of interest, dissent, exceptions, and decision authority. Any exception to the threshold requires a documented risk acceptance by the accountable owner and cannot waive a failed mandatory gate.

## 5. Provider-neutral adapter boundary

A provider adapter implements transport and provider-specific evidence retrieval only. It must not decide whether a research claim is true, make an RSI promotion decision, change the registry history, or grant production release authority.

The proposed logical operations are:

| Operation | Expected behavior | Prohibited behavior |
|---|---|---|
| `validate_statement(statement, expected_head)` | Check schema, canonical bytes, digest, registry ID, sequence, and expected prior anchor before network write. | Rewriting or silently normalizing signed statement bytes. |
| `submit_anchor(statement, signature, timestamp_evidence, idempotency_key)` | Submit an append-only object; return a provisional receipt reference and provider object-version metadata. | Replace, delete, or overwrite an accepted anchor. |
| `read_back(receipt_ref, verifier_context)` | Retrieve the exact object version using an independent verifier identity. | Reuse the writer's privileged session as independent verification. |
| `verify_receipt(receipt, trust_policy)` | Verify statement/receipt digests, signature, timestamp, retention evidence, observed head, and trust-policy version. | Treating provider success status or HTTP 2xx as proof of integrity. |
| `get_anchor_head(registry_id)` | Return the independently verified latest accepted sequence and digest, or an explicit unknown/unavailable state. | Returning a cached head as verified without freshness evidence. |
| `health_check()` | Report dependency health and capability state without exposing secrets. | Changing registry or retention state as a side effect. |

The interface is a design contract, not a settled API or implementation. The concrete request/response schema, error taxonomy, timeout budget, retry policy, and provider mapping must be versioned before coding an adapter.

### Idempotency and concurrency

The idempotency identity must bind at least the registry ID, sequence, and statement digest. Repeating an identical submission must return or resolve to the same accepted receipt. A request with the same registry ID and sequence but a different digest must be treated as a fork and quarantined. A lower sequence or mismatched expected prior anchor must be rejected. Concurrent writers must use an explicit compare-and-set or equivalent serialization control; best-effort ordering is insufficient.

The adapter must preserve the original request, provider response, exact object version, and verification output as separate evidence artifacts. Retries must be bounded, observable, and idempotent. Any timeout with an uncertain write outcome must trigger read-back/reconciliation before retrying.

### Error model

At minimum, distinguish: `INVALID_STATEMENT`, `IDENTITY_DENIED`, `SIGNING_FAILED`, `TIMESTAMP_INVALID`, `RETENTION_UNVERIFIED`, `SUBMISSION_OUTCOME_UNKNOWN`, `READ_BACK_FAILED`, `SIGNATURE_INVALID`, `STALE_HEAD`, `SEQUENCE_CONFLICT`, `FORK_DETECTED`, `PROVIDER_UNAVAILABLE`, and `QUARANTINED`.

Errors must carry a stable machine-readable code, correlation ID, observed registry/sequence/digest where safe, retryability classification, and evidence reference. They must not expose credentials, signing material, sensitive payloads, or direct personal identifiers.

## 6. Adapter conformance and acceptance tests

All tests must run in an isolated non-production environment using synthetic records. The evaluation plan, test vectors, provider configuration version, test identities, and expected results are fixed before execution.

| Test family | Required positive and negative cases | Acceptance evidence |
|---|---|---|
| Canonicalization | Identical statement produces identical canonical bytes and SHA-384 across supported implementations; reject unsupported fields and non-finite numbers. | Published test vectors, cross-implementation result set, digest report. |
| Signature integrity | Valid signature verifies; any mutation to signed bytes fails; unknown, revoked, or wrong-version keys fail. | Signed test fixtures, verifier output, key-version and revocation events. |
| Identity isolation | Correct subject/audience/scope succeeds; expired, wrong-audience, wrong-subject, and over-privileged identities fail. | Identity-policy export and negative-test report. |
| Trusted time | Trusted token validates; invalid authority, altered token, stale evidence, and unavailable authority fail closed. | Trust-root version, timestamp fixtures, validation logs. |
| Retention | Exact object version is retained; unauthorized delete/overwrite is denied; lock status and retention period are independently observable. | Provider configuration evidence, denial test, independent read-back. |
| Independent verification | Separate verifier retrieves the exact version and validates all receipt components; writer identity cannot impersonate verifier. | Verifier identity record, retrieval trace, verification report. |
| Monotonicity and concurrency | Identical retry is idempotent; stale head, lower sequence, duplicate sequence with different digest, concurrent fork, and rollback are rejected. | Concurrency harness report, fork/quarantine evidence, chain-head comparison. |
| Outage and uncertain writes | Timeout after submission is reconciled by read-back; bounded retry does not duplicate or overwrite; dependency outage blocks promotion. | Fault-injection report, retry trace, promotion-gate result. |
| Key lifecycle | Rotation overlap, retirement, revocation, compromise response, and trust-root update are independently verified. | Rotation/revocation test records and approved change evidence. |
| Privacy and logging | Payload/log scan confirms no raw datasets, credentials, tokens, or direct identifiers are emitted; metadata/linkability risks are documented. | Data-flow review, redaction tests, privacy assessment. |
| Export and restore | Exported statements and receipts verify offline; restore preserves exact object versions, chain continuity, and trust references. | Export bundle, offline verifier report, restore test. |
| Load and resilience | Measure throughput, p50/p95/p99 latency, queue delay, error rate, retry count, and recovery behavior under a pre-registered workload. | Workload model, raw test results, SLO comparison, bottleneck report. |

All tests must pass, or any non-pass must be dispositioned as a blocking defect. A test waiver cannot convert a missing control into a passing result.

### Performance and service objectives

Do not set a universal latency threshold before defining the expected anchor frequency, object size, concurrency, outage assumptions, and promotion workflow. The project owner must approve a workload model and SLO before the proof of concept. Report p50/p95/p99 end-to-end write and verification latency separately from provider API latency, plus throughput, availability, queue age, retry rate, and recovery time. A promotion gate must wait for independently verified evidence; asynchronous submission is acceptable only while the registry state remains explicitly pending and promotion remains blocked.

## 7. Staged decision and implementation lifecycle

| Stage | Exit condition | Permitted state |
|---|---|---|
| S0 — Design | Contract and scorecard approved; provider remains unselected. | `design_only` |
| S1 — Candidate review | Mandatory gates assessed; weighted evidence-backed scorecards completed. | `implementation_planned` only after an authorized selection decision. |
| S2 — Adapter build | Provider-specific code, threat model, secrets boundary, test harness, and code review completed. | `implemented_unverified` |
| S3 — Conformance | All mandatory adapter tests pass; independent read-back, retention, and recovery evidence reviewed. | `verified` for the tested adapter/environment only. |
| S4 — Controlled pilot | Time-bounded non-production pilot, named owners, monitored failure handling, and rollback/exit exercise. | Pilot status recorded separately; no production release authority. |
| S5 — Operational authorization | Separate organization-level risk acceptance, operational readiness, privacy/legal sign-off, independent assurance scope, and release authorization. | Outside WP-208; no automatic transition from adapter verification. |

A provider change, identity trust change, signing-key migration, retention-policy change, or material adapter release invalidates the relevant conformance evidence and requires impact assessment and targeted re-testing.

## 8. Governance ownership (RACI)

| Activity | Accountable | Responsible | Consulted / independent challenge |
|---|---|---|---|
| Provider selection and exceptions | Executive/service owner | Procurement and platform architecture | Security, privacy/legal, records management, independent risk |
| Identity and signing design | Security owner | IAM and cryptographic platform teams | Independent security assessor |
| Retention and legal-hold design | Records-management owner | Storage/platform operations | Privacy/legal, internal audit |
| Adapter implementation | Engineering owner | Adapter developers and SRE | Security engineering, independent test owner |
| Conformance acceptance | Risk/governance owner | Independent test team | Platform, security, privacy/legal |
| RSI promotion decision | Human release authority | Designated governance process | Independent evaluator; not the adapter or provider |

No actor may approve its own implementation evidence as the sole basis for acceptance.

## 9. Required selection and acceptance artifacts

Before a provider is selected, retain:

- approved evaluation plan and fixed scorecard version;
- candidate inventory and completed mandatory-gate evidence;
- reviewer-by-reviewer scores, rationale, conflicts, dissent, and decision record;
- data-flow, data-location, subprocessor, residency, and privacy/retention assessment;
- separation-of-duties and OIDC trust-mapping design;
- key custody, algorithm agility, rotation, revocation, and timestamp trust design;
- provider-specific retention mapping and independent read-back procedure;
- adapter API contract, threat model, SBOM/build provenance, and secret-handling design;
- conformance test plan, vectors, raw results, deviations, and independent review;
- SLO/workload model, outage/recovery runbooks, export/exit test, and pilot authorization.

## 10. Current project status and next gate

- Provider selection: **NOT SELECTED**.
- OIDC issuer and workload trust mapping: **NOT CONFIGURED**.
- Signing service and timestamp authority: **NOT SELECTED / NOT PROVISIONED**.
- Retention provider and independent verifier: **NOT SELECTED**.
- Adapter: **NOT IMPLEMENTED**.
- Conformance tests: **SPECIFIED, NOT EXECUTED**.
- External receipts: **NONE**.
- Production deployment or release authority: **NOT GRANTED**.

The next authorized activity is a documented requirements workshop and candidate evidence request. Do not write a provider-specific adapter until the accountable owner approves the candidate, all mandatory gates pass, a provider-neutral interface version is frozen, and the target data/residency/retention requirements are settled.
