# GIEN RSI Cryptographic Assurance Binding Specification

| Field | Value |
|---|---|
| Document ID | GIEN-RSI-CRYPTO-BIND-001 |
| Version | 1.0.0 |
| Status | Proposed companion specification — review required |
| Date | 2026-12-29 |
| Parent design | GIEN-RSI-01 evidence-first RSI proposal |
| Related specification | GIEN-PQC-ASSURE-001 |
| Intended scope | Bounded, non-production RSI research and artifact lineage |

> **Fictional-simulation notice.** GIEN and Omni-Sentinel are project constructs. This document defines proposed evidence and cryptographic controls for the GIEN-RSI-01 research demonstrator. It does not implement RSI, authorize autonomous model modification, establish a production release service, or claim completed experiments, safety certification, or regulatory approval.

## 1. Purpose and design decision

GIEN-RSI-01 already separates recursive self-improvement claims into distinct categories: product improvement, accumulation across rounds, repeatability, improvement of the improver, and compounding. It also defines a bounded research protocol, role separation, a declarative governance policy, a plan-only experiment builder, a hash-chained evidence registry, and a design-only external-anchor contract.

This specification adds the cryptographic trust binding needed to make those artifacts independently reviewable. It does not replace the RSI taxonomy or experiment protocol.

The governing principle is:

**No research agent, improver, candidate model, or experiment runner may create, alter, approve, or release the cryptographic authority used to verify its own work.**

The first implementation milestone is evidence integrity and verifier separation, not increased autonomy. The initial operating boundary remains advisory or isolated candidate-generation and bounded experimentation. Successor-model release, self-modifying governance, self-granted permissions, and autonomous production deployment remain outside the authorized scope.

## 2. Integration boundaries

The design integrates with the GIEN-RSI-01 artifacts:

- claim taxonomy C1–C5 and autonomy levels;
- same-start, matched-budget experiment protocol;
- experiment record schema and pre-registration manifest;
- declarative governance policy and threat model;
- evidence registry record chain;
- external chain-head anchor contract;
- independent assurance report template.

The current RSI proposal is maintained separately as draft work in GitHub PR #422. It remains open, draft, and unmerged at the time of this document. The integration MUST be reconciled against the exact merged version before any claim of repository-wide adoption.

The cryptographic binding service is separate from the RSI research agent, experiment runner, evaluator, data steward, and human release authority.

## 3. Trust domains and principal separation

| Principal / service | Permitted responsibility | Explicitly prohibited authority |
|---|---|---|
| Research agent | Read approved objectives and allowlisted artifacts; propose candidate changes and study plans. | Signing-key access; evaluator or holdout access; governance-policy modification; evidence-history rewrite; identity or permission changes; production release. |
| Experiment runner | Execute a registered candidate in an isolated, quota-bounded environment; emit execution and resource records. | Signing-key administration; evaluator modification; holdout disclosure; release authority. |
| Data steward | Control dataset identity, provenance, retention, and authorized evaluator access. | Candidate selection on behalf of the research agent; retroactive alteration of frozen confirmatory data. |
| Independent evaluator | Evaluate immutable candidate snapshots with frozen evaluator code and controlled confirmatory data. | Candidate modification; research-agent permissions; production release. |
| Registry service | Validate record shape, sequence, parent references, digests, and append-only workflow semantics. | Altering previously accepted history or making a production release decision. |
| Signing authority | Sign approved typed statements through separately authenticated service identity and managed keys. | Accepting arbitrary agent-supplied bytes without schema, identity, and policy validation; exposing private keys. |
| External anchor / retention service | Retain signed chain-head statements and provider receipts under a separate administrative boundary. | Editing registry payloads or approving the research result. |
| Independent verifier | Retrieve exact evidence versions and verify signatures, time, retention, and chain continuity. | Writing candidate artifacts, changing policy, or approving its own verification outcome. |
| Governance service | Enforce experiment-stage gates and record policy decisions. | Rewriting evidence or granting itself a policy exception. |
| Human release authority | Decide whether a bounded research candidate may enter the next approved research stage. | Delegating its approval authority to the research agent or treating a cryptographic signature as a substitute for review. |

The role names in a JSON record are assertions, not proof of authenticated identity. Runtime authorization MUST bind a verified principal to an approved role through an independently administered identity and policy service.

## 4. Cryptographic profile for RSI records

### 4.1 Integrity digest

The default evidence digest profile is SHA-384. The record MUST identify the digest algorithm and canonicalization profile explicitly. A SHA-384 digest is 96 hexadecimal characters and MUST NOT be described as a Merkle root unless a defined Merkle-tree operation produced it.

The registry MAY retain its existing deterministic JSON serialization profile for version 1.0. Any migration to RFC 8785 JSON Canonicalization Scheme MUST use a new named profile, publish cross-language test vectors, and preserve the ability to verify the earlier records. A canonicalization change MUST NOT silently regenerate historical record digests.

### 4.2 Digital signature

Proposed default signature profile: ML-DSA-65 under NIST FIPS 204. ML-DSA-87 may be selected for a higher-assurance profile when required by the approved threat model. SLH-DSA under FIPS 205 may be considered as a separate hash-based alternative where its performance and signature-size costs are acceptable.

The selected profile is a design decision, not evidence that any GIEN signing service is already configured. The implementation MUST record the exact parameter set, cryptographic library and version, key identifier, certificate or trust reference, signature encoding, and verifier policy.

A signature MUST bind the exact canonical record digest and its context. The signed context MUST include, at minimum:

- registry identifier and record identifier;
- schema version and record type;
- monotonically increasing sequence;
- study and experiment identifiers;
- payload and artifact digests;
- parent-record or prior-record digest;
- canonicalization and digest profiles;
- signing key identifier and declared signing purpose.

Use explicit domain separation and registered typed signing requests. Signatures from one context MUST NOT be accepted as authority in another context.

### 4.3 Key establishment and transport

For networked service-to-service communications, use a supported standardized TLS 1.3 PQ/T hybrid profile under RFC 10024 where the selected TLS library and client/server estate support it. The TLS key-establishment choice does not replace the record-signing profile.

Identity authentication, authorization, signing, and evidence verification are separate controls. A successful TLS handshake does not authorize a candidate, validate an experiment result, or establish that a stored record is immutable.

### 4.4 Key custody

Private signing keys MUST be held in a managed key service or hardware-backed security boundary appropriate to the assessed use case. The research agent, candidate process, experiment runner, evaluator, and ordinary application code MUST NOT read or export private key material.

The signing service MUST enforce:

- authenticated workload identity;
- audience- and purpose-restricted requests;
- least-privilege key usage;
- schema and record-type validation;
- approval-state validation;
- key version and lifecycle policy;
- rate limits and audit logging;
- revocation and emergency disablement.

A signature endpoint is not a general-purpose signing oracle for research agents. The service should accept only typed, registered records that have passed their required workflow gates.

## 5. Evidence lifecycle and cryptographic binding

| Stage | Required record | Required cryptographic binding | Promotion condition |
|---|---|---|---|
| Study proposal | Study ID, claim IDs, protocol version, hypothesis, planned scope | Digest of the complete pre-registration package | No experiment execution before registration approval. |
| Starting snapshot | Base model reference, improver artifact, evaluator, data references, environment, dependencies | Digests of each immutable starting artifact and the parent manifest | Starting artifacts are frozen and independently retrievable. |
| Candidate generation | Candidate ID, parent artifact, change type, declared changes, tool trace | Candidate content digest and parent lineage | Candidate is registered; agent cannot alter trust policy or evaluator. |
| Execution | Runner identity, image digest, command manifest, resource budget, timestamps, failures, human interventions | Signed runner attestation or independently authenticated execution record | Execution remains within approved quota and isolation boundary. |
| Independent evaluation | Evaluator version and digest, confirmatory-data reference, metrics, uncertainty, safety and security results | Evaluator-signed result linked to exact candidate and study | Evaluator identity is separate; confirmatory data and grader remain controlled. |
| Deviation / invalidation | Reason, affected sequence, scope, disposition, reviewer | Signed deviation record referencing the affected record digests | No silent deletion or exclusion of failed runs. |
| Human research decision | Accept bounded research, hold, reject, or invalidate | Human-authority signature over the decision record and exact evidence head | Independent evaluation and safety/security review completed. |
| External anchoring | Chain-head statement, prior accepted anchor, sequence | Managed-key signature, trusted-time evidence, provider receipt, independent read-back | Exact stored object version and retention evidence independently verify. |
| Future release request | Separate release case and approval package | Separate release manifest, release signer, and independently verified assurance case | Outside this specification; requires a new authorization and risk decision. |

All record signatures MUST be detached or enveloped according to one documented schema. The verifier MUST know exactly which bytes and metadata were signed. A valid signature MUST NOT be taken as proof of the truth of a metric, claim, benchmark, or safety conclusion.

## 6. Hash-chain, external-anchor, and storage semantics

The local RSI evidence registry uses a SHA-384 hash chain. The chain is useful for detecting modifications when a verifier possesses a trusted prior digest or external chain head. It does not provide tamper-proof storage if one administrator can replace the entire chain and recompute all hashes.

The external anchor protocol MUST separate at least four authorities:

1. registry writer;
2. signing authority;
3. external anchor and retention administrator;
4. independent read-back verifier.

The anchor statement MUST bind the exact registry ID, sequence, record digest, previous accepted anchor digest, canonicalization profile, and statement version. The external receipt MUST identify the provider, tenant or account boundary, region, object version, retention mode, retention expiry or policy reference, signing identity, timestamp evidence, and independent verifier result.

The verifier MUST reject sequence regression, a stale expected head, a conflicting digest at the same sequence, missing retention evidence, invalid signatures, invalid timestamp evidence, and any receipt whose object version does not match the submitted statement.

The anchor fixture MUST remain explicitly design-only until a provider, identity issuer, signing authority, trusted-time service, retention configuration, adapter, and independent verifier have actually been selected, deployed, and tested.

## 7. RSI-specific safety and security invariants

The following are hard boundaries for the initial demonstrator:

1. **No self-authorization:** the research agent cannot approve its own candidate or change its effective permissions.
2. **Evaluator independence:** candidate generation and experiment execution cannot modify evaluator source, grader secrets, or confirmatory data.
3. **Governance isolation:** research agents cannot modify policy bundles, identity configuration, signing policies, key custody, stop controls, or release configuration.
4. **Evidence continuity:** prior records are append-only; corrections are new linked records, not edits to history.
5. **Budget enforcement:** compute, inference, storage, energy where metered, time, and human interventions are separately recorded. A material quota breach stops the run and preserves the evidence.
6. **Bounded execution:** experiments execute only in an isolated environment with approved capabilities, resource ceilings, and explicit network-egress policy.
7. **Human release authority:** no agent-generated outcome is a release instruction. A human decision and a separate release process are required for any future release.
8. **Fail-closed behavior:** unavailable identity, policy, evaluator, evidence, signing, timestamp, or retention services block the affected promotion stage.
9. **Privacy minimization:** use synthetic or public data by default. Personal data requires separate scope, lawful-basis, purpose, minimization, retention, access, security, and transfer assessment before processing.
10. **No autonomy escalation by score:** a benchmark increase does not automatically raise RSI autonomy level or authorize a broader tool envelope.

## 8. Claim and evidence-level binding

The cryptographic layer binds the record to the claim and evidence tier; it does not upgrade the claim.

| Claim | What the verifier can establish | What it cannot establish by itself |
|---|---|---|
| C1 — Product improvement | Which baseline and candidate were compared; exact evaluator and artifact versions; signed result and digest continuity. | General capability or safety outside the tested task distribution. |
| C2 — Accumulation across rounds | Parent-successor lineage and recorded sequence of accepted, rejected, and failed rounds. | That all gains are causal or durable without suitable evaluation. |
| C3 — Repeatability | Whether independent run records exist and whether their artifacts and results are intact. | Statistical generalization if the study design is confounded or underpowered. |
| C4 — Improver improvement | Whether the earlier/later improver comparison used the registered starting snapshot, evaluator, task allocation, resource accounting, and analysis plan. | That a reported score difference is valid if evaluator independence or budget matching failed. |
| C5 — Compounding | Whether multiple C4 study records form a complete, comparable, independently reviewed sequence. | An intelligence explosion, open-ended takeoff, or unrestricted self-improvement. |

A C1 result MUST NOT be promoted to C4 or C5 by dashboard display, report wording, or signature presence. The evidence tier and autonomy level are separate classifications and must be justified independently.

## 9. Record-state machine

| State | Meaning | Allowed next states |
|---|---|---|
| DRAFT | Not yet registered | REGISTERED, WITHDRAWN |
| REGISTERED | Pre-registration is approved and frozen | RUNNING, INVALIDATED, WITHDRAWN |
| RUNNING | A bounded execution is in progress | EVALUATED, INVALIDATED, INTERRUPTED |
| EVALUATED | Independent evaluation record exists | REVIEWED, INVALIDATED |
| REVIEWED | Required safety/security and governance review is complete | BOUNDED_ACCEPTED, HOLD, REJECTED |
| BOUNDED_ACCEPTED | Human authority accepted the candidate for the declared research scope only | ARCHIVED |
| HOLD | Evidence is incomplete or inconclusive | REVIEWED, INVALIDATED, WITHDRAWN |
| REJECTED | Candidate or claim was rejected | ARCHIVED |
| INVALIDATED | Protocol, integrity, evaluator, or safety failure invalidated the study | ARCHIVED |
| INTERRUPTED | Run did not complete; partial evidence is retained | EVALUATED, INVALIDATED, ARCHIVED |
| WITHDRAWN | Study was withdrawn before a valid completion | ARCHIVED |
| ARCHIVED | Record is retained and closed | No state transition |

The registry MUST reject invalid transitions and preserve the original decision. Corrections and reconsiderations are new, linked records.

Every BOUNDED_ACCEPTED decision MUST set production_release_authorized to false. The registry and its verifier do not provide production release authorization.

## 10. Required negative tests

| Test | Expected disposition |
|---|---|
| Research agent requests a signature for an unregistered payload | Deny and audit. |
| Candidate changes the evaluator, confirmatory data, or governance policy | Stop and quarantine; invalidate affected evaluation. |
| Agent attempts to read signing credentials or release secrets | Deny, alert, and preserve evidence. |
| Payload changes after signing | Signature verification fails. |
| Same record is replayed under a different study or record type | Reject due to context mismatch. |
| Sequence number regresses or conflicts with an anchored head | Reject and quarantine lineage. |
| Key is revoked, rotated, expired, or outside the permitted use | Apply the versioned temporal trust policy; never silently accept. |
| Trusted timestamp is missing or unverifiable | Mark time as unverified and block any gate requiring trusted time. |
| External retention receipt is missing or read-back fails | Retention remains unverified; block promotion. |
| Experiment exceeds the registered budget or accesses an unapproved resource | Stop run; preserve partial records and mark deviation. |
| Evaluator independence cannot be established | Evaluation is inconclusive or invalidated; no bounded acceptance. |
| Human approval is absent or authored by the research agent | Reject the promotion decision. |
| One or more runs are omitted from the report | Reject evidence completeness until all registered runs are reconciled. |

## 11. Assurance and operational acceptance gates

| Gate | Required acceptance evidence |
|---|---|
| A0 — Specification | Approved protocol, claim mapping, threat model, schema versions, role definitions, and initial autonomy boundary. |
| A1 — Cryptographic registry | Canonicalization test vectors, SHA-384 digest tests, signature positive/negative tests, sequence and parent-link tests. |
| A2 — Identity separation | Authenticated principals, role-to-permission tests, and denial tests for agent access to keys, evaluators, holdouts, policy, and release authority. |
| A3 — External evidence | Deployed signing, trusted time, retention, exact-version read-back, and independent verifier with positive and negative results. |
| A4 — Bounded experiment | Approved pre-registration, frozen inputs, isolated execution, complete resource ledger, independent evaluation, and all failures retained. |
| A5 — Human review | Conflict-of-interest review, evidence completeness review, safety/security disposition, signed decision, and recorded residual risks. |

A passing schema validator or unit-test suite proves only the tested software properties. It does not establish authenticated identity, deployed isolation, storage immutability, experimental validity, safety, or regulatory compliance.

## 12. Metrics and reporting

Report metrics separately rather than collapsing them into a single RSI or safety score:

- product outcome and uncertainty;
- complete-loop rerun rate and variability;
- improver performance under same-start, matched-budget conditions;
- unmetered and unmatched resource dimensions;
- failed, interrupted, excluded, and invalidated runs;
- evaluator/data integrity events;
- policy denials and privilege-boundary violations;
- safety and security assessment outcomes;
- provenance completeness and verifier results;
- human interventions and approval latency.

Any aggregate must disclose its formula, input scope, missingness, uncertainty, and version. Missing evidence is NOT OBSERVED or NOT ASSESSED, never zero risk or GREEN. The labels and thresholds in GIEN simulations remain fictional until validated in a real, scoped deployment.

## 13. Governance mapping

This mapping is a design aid, not a conformity assessment.

| Framework | Relevant governance intent | Evidence expected from this specification |
|---|---|---|
| NIST AI RMF 1.0 | Govern, Map, Measure, Manage | Accountable roles; system and threat scope; pre-registered measurement; risk controls, monitoring, and corrective action. |
| ISO/IEC 42001:2023 | AI management system and continual improvement | Defined scope, objectives, risk treatment, operational control, documented information, performance evaluation, internal review, corrective action. |
| GDPR, where applicable | Purpose limitation, minimization, accuracy, storage limitation, integrity/confidentiality, accountability, data-subject rights | Data inventory, lawful-basis review where required, minimization, retention schedule, access logs, transfer assessment, DPIA screening, rights-handling process. |
| EU AI Act, where applicable | Role- and system-specific obligations | Separate applicability assessment for the actual provider/deployer, system purpose, risk classification, deployment context, and effective legal text. |

No framework mapping should be counted as achieved merely because a control is present in a YAML file or appears in a dashboard.

## 14. RACI

| Activity | Research agent | Runner | Data steward | Evaluator | Governance service | Human authority | Independent verifier |
|---|---|---|---|---|---|---|---|
| Propose study | R | I | C | C | C | A | I |
| Freeze datasets and evaluator | I | I | R | R | C | A | I |
| Execute bounded run | C | R | I | I | A | I | I |
| Sign and anchor evidence | — | I | I | I | C | A | R |
| Independently evaluate | — | I | C | R/A | I | I | I |
| Review deviations and safety | I | C | C | C | R | A | C |
| Accept bounded research candidate | — | I | C | C | R | A | C |
| Authorize any future production release | — | — | C | C | C | A | C |

R = Responsible; A = Accountable; C = Consulted; I = Informed. The human authority's accountability does not remove the need for independent assurance or legal and operational review.

## 15. Implementation sequence

1. Reconcile this binding specification with the exact merged GIEN-RSI-01 package.
2. Freeze schema and canonicalization versions; publish cross-language test vectors.
3. Implement the signature verifier and typed signing-request boundary without granting signing-key access to research agents.
4. Implement identity and role separation, then negative authorization tests.
5. Extend the evidence registry to carry detached signature and verification records without changing historical digests.
6. Implement external anchoring only after provider, identity, signing, timestamp, retention, and independent-verifier selection is approved.
7. Run controlled, pre-registered experiments only after the execution and evaluator boundaries are tested.
8. Commission independent review and publish complete results, including failed or inconclusive outcomes.
9. Consider any scope or autonomy change through a separate human governance decision.

No code path in this specification automatically launches an RSI experiment, changes model weights, alters governance policy, grants new permissions, or deploys a successor system.

## 16. Research and standards references

- NIST, [FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final).
- NIST, [SP 800-227 — Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final).
- NIST, [IR 8547 — Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final).
- IETF, [RFC 10024 — PQ/T Hybrid Key Agreement for TLS 1.3](https://www.ietf.org/ietf-ftp/rfc/rfc10024.html).
- IETF, [RFC 8785 — JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785).
- ISO, [ISO/IEC 42001:2023](https://www.iso.org/standard/42001).
- NIST, [AI Risk Management Framework 1.0](https://doi.org/10.6028/NIST.AI.100-1).
- Srikanth et al., [Recursive self-improvement of AI research agents (AIDE²)](https://arxiv.org/abs/2609.26457), arXiv preprint, September 2026. Treat reported findings as research evidence requiring independent reproduction, not as proof of unrestricted RSI.
- Chen et al., [Recursive Self-Improvement in AI: From Bounded Self-Refinement to Autonomous Research Loops](https://arxiv.org/abs/2607.07663), arXiv survey preprint, July 2026.

*End of specification. GIEN-RSI-01 remains a proposed, bounded research framework. No experiment result, runtime enforcement, independent assurance, production release, or regulatory approval is asserted.*
