# GIEN Post-Quantum Cryptographic Assurance Specification

| Field | Value |
|---|---|
| Document ID | GIEN-PQC-ASSURE-001 |
| Version | 1.0.0 |
| Status | Proposed engineering specification — review required |
| Date | 2026-12-29 |
| Scope | GIEN / Omni-Sentinel / Sentinel governance-simulation architecture |
| Classification | Public engineering design; no secrets or operational key material |

> **Fictional-simulation notice.** GIEN, Omni-Sentinel, Sentinel, their registries, control IDs, service names, and target deployment are project constructs. This specification is a proposed architecture. It does not establish a deployed PQC service, FIPS-validated cryptographic module, live WORM retention, legal compliance, certification, or regulatory approval. NIST and IETF publications cited below are real standards and guidance.

## 1. Executive summary

This specification defines a crypto-agile, post-quantum cryptography (PQC) architecture for protecting GIEN evidence, software provenance, service communications, identity assertions, and long-lived supervisory records.

PQC algorithms are designed to run on conventional computing hardware; they do not require a quantum computer or a quantum communications channel. The target architecture therefore uses finalized NIST PQC algorithms and appropriately scoped IETF protocol specifications on classical infrastructure. Quantum key distribution (QKD) is not a baseline dependency and is treated as a separately assessed, optional transport technology.

The design separates five security properties that must not be conflated:

1. **Confidentiality and key establishment:** establish shared secrets using an approved key-encapsulation mechanism (KEM), then derive symmetric traffic keys through the protocol's specified key schedule.
2. **Authentication and authorization:** establish who or what is communicating through authenticated identity, certificates, workload identity, and policy enforcement.
3. **Integrity and origin authentication:** sign exact, typed evidence statements and verify them independently.
4. **Evidence continuity:** link records through explicit hash-chain or Merkle-tree semantics and preserve independently verifiable external receipts.
5. **Durable retention:** obtain provider-generated object-version and retention evidence, then read the exact object version back using a separately administered verifier.

A digest is not a signature; a signature is not a trusted timestamp; a hash chain is not immutable storage; a configured retention label is not proof of an enforced retention lock; and a successful cryptographic check does not prove that the underlying claim is true.

## 2. Scope and non-scope

### 2.1 In scope

- Cryptographic inventory and risk-based migration.
- FIPS 203 ML-KEM for key establishment.
- FIPS 204 ML-DSA and FIPS 205 SLH-DSA for digital signatures.
- Post-quantum / traditional hybrid TLS 1.3 key agreement specified by applicable IETF RFCs, where supported by the selected protocol implementation.
- Evidence manifests, signatures, digests, registry continuity, key custody, rotation, revocation, verification, and storage-retention receipts.
- Cryptographic agility, interoperability, negative testing, operational monitoring, and incident recovery.
- Clear separation of PQC status from QKD and from zero-knowledge proof-system security.

### 2.2 Out of scope

- Claims that any cryptographic algorithm is unbreakable or guaranteed secure indefinitely.
- Deployment of quantum hardware, QKD appliances, or dedicated quantum links.
- A proprietary TLS key combiner or custom cryptographic protocol.
- Treating an experimental or draft algorithm as a final NIST standard.
- Treating the repository's local HMAC demonstration logger as a PQC implementation or as immutable WORM storage.
- Declaring the GIEN simulation, its metrics, or any associated control certified or regulator-approved.

## 3. Standards baseline and status

The implementation owner MUST maintain a versioned standards register and check current errata, transition guidance, implementation support, and applicable sector requirements before approving an algorithm profile.

| Reference | Role in this specification | Status / implementation rule |
|---|---|---|
| NIST FIPS 203 | ML-KEM key encapsulation | Final standard. KEM only; not a digital-signature algorithm. Check the NIST errata notice and implementation updates. |
| NIST FIPS 204 | ML-DSA digital signatures | Final standard for signature generation and verification. |
| NIST FIPS 205 | SLH-DSA stateless hash-based signatures | Final standard for signature generation and verification. |
| NIST SP 800-227 | Safe implementation and use of KEMs | Final publication, September 2025; use for KEM design and implementation review. |
| NIST IR 8547 | Transition away from quantum-vulnerable public-key algorithms | Final publication, October 27, 2026; use its final tables and migration guidance, not superseded draft summaries. |
| RFC 10024 | PQ/T hybrid key agreement for TLS 1.3 | Internet Standards Track RFC, published August 2026 and categorized as Proposed Standard. It defines three hybrid groups; verify current errata and implementation support before deployment. |
| RFC 9794 | Terminology for post-quantum / traditional hybrid key establishment | Use consistent terminology and avoid describing a hybrid exchange as a pure-PQC exchange. |
| RFC 9935 | ML-KEM algorithm identifiers in X.509 PKI | Does not make ML-KEM a drop-in replacement for a conventional signature identity certificate. Respect the RFC's protocol applicability limits. |
| RFC 8785 | JSON Canonicalization Scheme | Candidate canonicalization profile for cross-language signed JSON. Adoption requires test vectors and a versioned migration; never silently reinterpret existing digests. |

NIST published FIPS 203, 204, and 205 on August 13, 2024. NIST IR 8547 is now final. Its transition tables describe the planned deprecation and disallowance of specified quantum-vulnerable algorithms under NIST standards and guidelines, including the post-2030 and post-2035 transition milestones for RSA, ECDSA, and EdDSA signatures. Those NIST timelines are not automatically a universal legal deadline for every private organization or jurisdiction. Each deployment must map the guidance to its own regulatory, contractual, and risk context.

NIST has identified an issue in FIPS 203 for correction in a future update. Implementers MUST monitor the FIPS 203 errata page and relevant implementation advisories. The algorithm name alone is not evidence that a particular library, HSM, or cryptographic module is correctly implemented or validated.

Falcon / FN-DSA MUST NOT be labelled a final FIPS-approved algorithm unless and until the applicable final standard is published and adopted by the relevant policy. Experimental, draft, or selected-for-standardization status must be recorded distinctly from final standardization.

FIPS algorithm conformance and FIPS 140 module validation are separate questions. A FIPS-specified algorithm does not, by itself, prove that the deployed cryptographic module has an applicable validation certificate.

## 4. Threat model

The migration addresses, at minimum:

- **Harvest-now, decrypt-later:** an adversary records encrypted traffic or stored ciphertext today for possible future decryption.
- **Future public-key compromise:** a cryptographically relevant quantum computer could undermine widely deployed RSA and elliptic-curve public-key mechanisms.
- **Long-lived signature exposure:** previously signed evidence may become difficult to authenticate if its signature scheme is later considered quantum-vulnerable and no trustworthy migration evidence is retained.
- **Key compromise and misuse:** a valid signature can be produced by a compromised or improperly authorized key.
- **Implementation failure:** side channels, faulty randomness, malformed-input handling, downgrade behavior, dependency vulnerabilities, and incorrect parameter selection can defeat an otherwise sound algorithm choice.
- **Protocol confusion:** KEM, signature, hash, timestamp, attestation, and storage-retention claims may be incorrectly treated as interchangeable.
- **Supply-chain compromise:** altered libraries, build artifacts, certificate profiles, or signing integrations can undermine evidence authenticity.
- **Evidence equivocation:** two different records may be asserted at the same sequence, or an entire local hash chain may be replaced if no trusted external head exists.

PQC reduces exposure to specified quantum attacks; it does not remove classical threats, implementation risk, insider risk, compromised endpoints, or incorrect governance decisions.

## 5. Approved algorithm profiles

The following are project-proposed default profiles. Final parameter selection requires a documented threat model, interoperability review, library support, benchmark results, and approval by the cryptographic control owner.

### 5.1 Key establishment

| Profile | Algorithm | Intended use | Decision rule |
|---|---|---|---|
| KEM-BASE | ML-KEM-768 (FIPS 203) | Default candidate for new general-purpose PQ key establishment | Preferred baseline where the protocol and implementation support it. |
| KEM-HIGH | ML-KEM-1024 (FIPS 203) | Higher-assurance profile | Use where the risk assessment justifies the additional size and computational cost. |
| KEM-LOW | ML-KEM-512 (FIPS 203) | Restricted compatibility or resource-constrained profile | Not a silent fallback; requires explicit risk acceptance and policy approval. |

A KEM establishes shared secret material. It does not itself encrypt application records, authenticate the peer, authorize an action, or sign a message. The implementation MUST use the protocol-defined KDF and authenticated-encryption construction. It MUST NOT invent a local KEM combiner or improvise a key schedule.

### 5.2 Digital signatures

| Profile | Algorithm | Intended use | Decision rule |
|---|---|---|---|
| SIG-BASE | ML-DSA-65 (FIPS 204) | Default candidate for typed evidence and software-provenance signatures | Preferred baseline where supported by the PKI, signer, verifier, and target consumers. |
| SIG-HIGH | ML-DSA-87 (FIPS 204) | Higher-assurance signing profile | Use where the risk assessment and interoperability requirements justify it. |
| SIG-DIVERSITY | SLH-DSA (FIPS 205) | Alternative hash-based signature profile | Use as a separately governed algorithm-diversity profile, with its larger signatures and performance trade-offs measured. |

ML-KEM MUST NOT be used as a digital signature. ML-DSA and SLH-DSA MUST NOT be represented as KEMs. A cryptographic profile MUST state algorithm, parameter set, implementation version, key identifier, certificate or trust-anchor reference, usage purpose, and verifier policy.

### 5.3 Hybrid TLS 1.3

For supported TLS 1.3 deployments, the implementation SHOULD evaluate the three hybrid groups specified in RFC 10024 (an internet Standards Track RFC categorized as Proposed Standard), subject to current errata and implementation support:

- X25519MLKEM768;
- SecP256r1MLKEM768; and
- SecP384r1MLKEM1024.

The preferred group depends on the applicable crypto policy, client and server support, interoperability, performance, and whether the classical component must itself be FIPS-approved. Where policy requires a FIPS-approved traditional component, evaluate the NIST-curve groups rather than assuming X25519 meets that requirement.

The deployment MUST use a protocol implementation that conforms to the relevant RFCs and their current errata. RFC 10024 is a Proposed Standard, not an IETF internet Standard in the STD series; deployment approval therefore requires explicit protocol-policy acceptance and interoperability evidence. It MUST NOT create a proprietary hybrid group, custom combiner, or undocumented downgrade path. A successful hybrid key exchange does not automatically make the certificate-authentication scheme post-quantum. Authentication and certificate migration require their own profile and interoperability tests.

### 5.4 PKI and certificates

The PKI design MUST separately specify:

- certificate signature algorithms and permitted parameter sets;
- certificate public-key algorithm identifiers;
- trust-anchor and intermediate-certificate transition;
- workload identity and subject-to-role mapping;
- certificate validity, renewal, revocation, and emergency replacement;
- mixed classical/PQC path validation during transition;
- relying-party support and failure behavior.

RFC 9935 specifies ML-KEM algorithm identifiers for X.509. It describes KEM certificates and their application limits; an ML-KEM certificate is not a drop-in signing identity certificate. TLS use of ML-KEM certificates requires protocol-specific support. Conventional certificate authentication and evidence signing require signature profiles and PKI support appropriate to those uses.

## 6. QKD and quantum cryptography boundary

QKD is not the default confidentiality or key-establishment architecture for GIEN. The baseline is standardized PQC on conventional computing and network infrastructure.

Any future QKD proposal MUST be a separate architecture decision with a dedicated threat model, authenticated source protocol, physical-link and equipment assessment, endpoint security review, operational recovery plan, and interoperability analysis. QKD does not authenticate the communicating source by itself; it requires an independent authentication mechanism. It also requires specialized equipment and physical communications infrastructure.

The NSA's published QKD guidance identifies significant limitations and does not recommend QKD for U.S. National Security Systems unless those limitations are overcome. That statement is not a universal ban, but it is a reason not to assume that a QKD link is inherently safer or a substitute for a complete authenticated cryptographic architecture.

## 7. Evidence envelope and signature semantics

Every signed evidence artifact MUST bind the signature to one unambiguous, versioned statement. The proposed logical envelope is:

| Field | Requirement |
|---|---|
| envelope_schema | Immutable schema identifier and version |
| record_id | Globally unique record identifier |
| record_type | Typed value such as study registration, run accounting, evaluation, or promotion decision |
| sequence | Monotonic registry sequence |
| created_at | Claimed creation time, explicitly distinguished from trusted timestamp evidence |
| source_identity | Authenticated issuer, subject, audience, and workload identity references |
| artifact_refs | Immutable artifact identifiers and digests |
| canonicalization_profile | Versioned canonicalization algorithm |
| digest_algorithm | SHA-384 or an explicitly approved alternative |
| payload_digest | Digest of the canonical payload |
| previous_record_digest | Prior chain record digest, if using a hash chain |
| signature_profile | Algorithm, parameter set, key ID, and signature encoding |
| signature | Detached or enveloped signature over the precisely defined signed bytes |
| timestamp_evidence | Trusted timestamp token or independently verifiable time evidence, if configured |
| verification_record | Verifier identity, policy version, result, and verification time |
| storage_receipt | Provider object version, retention mode, retain-until value, and read-back evidence, if configured |

The signature MUST cover the canonicalized envelope fields that determine record meaning, identity, sequence, artifact references, and lineage. It MUST use a domain-separated signing context so a signature made for one record type cannot be reinterpreted as authority for another purpose.

A digest establishes a content identifier; it does not establish origin. A valid signature establishes that the corresponding private key signed the defined bytes; it does not establish that the statement is factually correct or that the signer had appropriate authority. A trusted timestamp, a chain anchor, and a retention receipt are separate evidence objects.

The current RSI evidence-registry draft uses canonical JSON with sorted keys, compact separators, UTF-8, and rejection of non-finite numbers. If RFC 8785 is adopted, the migration MUST introduce a new named canonicalization profile, cross-language test vectors, and explicit versioning. Existing digests MUST NOT be recomputed or reinterpreted silently.

A SHA-384 digest contains 96 hexadecimal characters. A SHA-384 batch digest MUST NOT be labelled a Merkle root unless a defined Merkle-tree construction was actually performed. Hash-chain and Merkle-tree semantics MUST be separately named and tested.

## 8. Key custody, lifecycle, and separation of duties

Signing and key-establishment keys MUST be held by an approved cryptographic service or hardware-backed key-management boundary suitable for the assessed use case. Private signing keys MUST NOT be stored in source control, model prompts, agent workspaces, experiment containers, browser storage, or ordinary application configuration.

At minimum, the lifecycle MUST cover:

1. key generation and entropy-source approval;
2. algorithm and parameter-set authorization;
3. key identifier and certificate binding;
4. permitted usage and least-privilege signing policy;
5. backup and recovery, where permitted;
6. scheduled rotation and emergency rotation;
7. revocation and compromised-key response;
8. old-key verification and archival trust;
9. algorithm deprecation and replacement;
10. independent audit of administrative operations.

The research agent and experiment runner MUST have no direct access to signing credentials, KMS/HSM administration, trust-root configuration, production secrets, or release credentials. The signing service MUST authenticate the caller independently and accept only registered, typed signing requests.

A key rotation MUST preserve the verification history required for previously signed records. The verifier MUST be able to distinguish a signature made before a key compromise, after revocation, or under a retired algorithm according to a documented temporal trust policy. A signature timestamp alone is not sufficient proof of when the private key was actually used unless the timestamp source and signing process are independently trusted.

## 9. Immutable-retention and independent-verification boundary

A production evidence-retention service MUST be independently administered from the registry writer and signing authority.

The minimum target-state process is:

1. freeze and validate the registry head;
2. canonicalize and digest the exact chain-head statement;
3. sign the statement using a managed signing authority;
4. obtain independently verifiable trusted-time evidence;
5. write the signed statement under a separately administered retention boundary;
6. capture the provider's object-version and retention evidence;
7. read the exact stored object version back using an independent verifier identity;
8. verify content digest, signature, timestamp, retention, monotonic sequence, and prior-anchor continuity;
9. record the full verification result as a separate audit event.

Failures, forks, missing receipts, unavailable verifiers, and uncertain retention states MUST block promotion and be preserved for incident review. No recovery process may silently rewrite an earlier anchor.

The repository's current pqc_worm_logger.py is a local simulation logger. It writes JSON, computes a SHA-384 canonical batch digest, and produces a demo HMAC tag. It does not implement S3 Object Lock, a Merkle tree, FIPS PQC signing, trusted time, or independent cloud retrieval. Its output MUST remain labelled SIMULATED.

## 10. Migration and crypto-agility plan

| Stage | Activities | Exit evidence |
|---|---|---|
| M0 — Inventory | Locate public-key cryptography in TLS, PKI, code signing, software updates, workload identity, device identity, backups, archives, and third-party integrations. | Versioned inventory with owner, algorithm, key size, usage, data lifetime, dependency, and replacement constraints. |
| M1 — Prioritize | Rank flows by confidentiality lifetime, exposure, business impact, cryptographic dependency, and migration difficulty. | Approved risk-ranked migration register. |
| M2 — Profile | Select allowed KEM, signature, hybrid protocol, certificate, digest, and canonicalization profiles. | Signed algorithm policy and interoperability matrix. |
| M3 — Pilot | Implement a test-only PQC KEM and signature path; measure message sizes, latency, memory, CPU, certificate-chain growth, and failure modes. | Reproducible benchmark and known-answer results. |
| M4 — Hybrid rollout | Enable supported standardized PQ/T hybrid TLS profiles; monitor downgrade, fallback, interoperability, and client failures. | Exact implementation versions, protocol traces, test results, and exception approvals. |
| M5 — Evidence signing | Sign manifests and evidence envelopes with the approved PQ signature profile; add independent verification and key lifecycle controls. | Positive/negative signature verification, key-custody evidence, and archive verification tests. |
| M6 — Retention | Integrate provider-enforced retention, exact object versions, trusted time, and independent read-back. | Provider receipts and independent verification record. |
| M7 — Decommission | Retire vulnerable algorithms only after dependency analysis, policy approval, and consumer migration evidence. | Approved removal record and no unexplained classical-only path. |

Crypto-agility MUST be designed into algorithm identifiers, schema versions, key IDs, policy bundles, certificate profiles, telemetry, and evidence envelopes. It MUST NOT be implemented as silent fallback to a weaker or non-approved algorithm.

Performance thresholds MUST be measured on representative hardware and production-like traffic. This specification sets no unsupported latency target. Results must report algorithm, parameter set, implementation build, hardware, workload, sample size, percentiles, error rate, and baseline.

## 11. Verification and negative-test requirements

| Test | Expected result |
|---|---|
| Valid ML-DSA signature over the exact registered envelope | Verify successfully and bind result to the declared key and policy. |
| Altered payload after signing | Reject. |
| Wrong algorithm or parameter-set identifier | Reject unless explicitly allowed by the policy version. |
| Wrong signing context or record type | Reject. |
| Revoked or unauthorized signing key | Reject under the effective trust policy. |
| Expired or invalid certificate chain | Reject or classify as unverifiable according to the documented archival policy. |
| Duplicate sequence with identical digest | Idempotent handling; no second conflicting record. |
| Duplicate sequence with different digest | Detect fork and quarantine the lineage. |
| Stale prior anchor or sequence regression | Reject; preserve the prior accepted anchor. |
| Missing trusted-time or retention evidence | Mark unverified and block promotion. |
| Verifier outage | Fail closed for promotion; preserve the pending evidence. |
| Classical-only downgrade during a PQC-required session | Reject or route through an explicit, time-bounded exception policy. |
| Cross-language canonicalization mismatch | Reject before signature acceptance; retain test vector and diagnostic. |
| Key rotation and archival verification | Verify old records against the approved historical trust policy and new records with the new key. |

All test outputs MUST be tied to the exact source commit, dependency lockfile, cryptographic library build, configuration, test vectors, and execution environment.

## 12. Operational controls and incident handling

The service owner MUST monitor:

- algorithm and parameter-set use;
- classical-only connection count and approved exceptions;
- handshake failure and downgrade attempts;
- signature-verification failures;
- key age, rotation, revocation, and usage anomalies;
- certificate and trust-anchor expiry;
- evidence-chain continuity and fork detection;
- storage-retention configuration and independent read-back;
- verifier availability and trusted-time validation;
- library, module, firmware, and standards errata.

A suspected key compromise, verification defect, algorithm deprecation, chain fork, or retention failure MUST trigger an incident record. Containment and recovery MUST preserve existing evidence and must not silently replace trust roots or rewrite history.

## 13. Governance and accountability

| Role | Accountability |
|---|---|
| Cryptographic control owner | Owns algorithm policy, standards register, profile approvals, and migration risk. |
| PKI / key-management owner | Owns certificate hierarchy, key custody, rotation, revocation, and recovery. |
| Platform engineering | Implements protocol and service integration, dependency controls, and observability. |
| Evidence service owner | Owns schemas, canonicalization, chain semantics, receipt collection, and retention integration. |
| Independent verifier | Independently verifies signatures, timestamps, storage receipts, and chain continuity. |
| Security assurance | Reviews threat model, tests, exceptions, and incident readiness. |
| Data-protection / legal reviewer | Reviews data flows, retention, transfers, and applicable legal constraints. |
| Human release authority | Approves scoped deployments only after all required technical and governance evidence is accepted. |

No operator may both administer the evidence-retention boundary and independently attest to that boundary's correctness.

## 14. Acceptance criteria

The specification is ready for an implementation pilot only when:

- the cryptographic inventory is complete for the selected pilot scope;
- approved algorithm and protocol profiles are versioned;
- the implementation and module validation status are documented accurately;
- key custody and role separation are independently tested;
- canonicalization and signature test vectors pass across supported implementations;
- positive and negative cryptographic tests are retained;
- the evidence chain distinguishes a digest, signature, timestamp, Merkle proof, and storage receipt;
- independent read-back verifies the exact stored version and retention state;
- migration exceptions have owner, rationale, expiry, compensating control, and review date;
- the reviewer accepts residual risks and the pilot boundary.

A document review, schema validation, or passing unit test alone does not satisfy these criteria.

## 15. Primary references

1. NIST, [FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final).
2. NIST, [FIPS 204 — Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final).
3. NIST, [FIPS 205 — Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final).
4. NIST, [SP 800-227 — Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final).
5. NIST, [IR 8547 — Transition to Post-Quantum Cryptography Standards, final, October 2026](https://csrc.nist.gov/pubs/ir/8547/final).
6. IETF, [RFC 10024 — Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html). Published August 2026 as an internet Standards Track RFC categorized Proposed Standard; check the RFC status and errata before implementation.
7. IETF, [RFC 9794 — Terminology for Post-Quantum Traditional Hybrid Schemes](https://www.rfc-editor.org/rfc/rfc9794).
8. IETF, [RFC 9935 — X.509 Algorithm Identifiers for ML-KEM](https://www.ietf.org/ietf-ftp/rfc/rfc9935.pdf).
9. IETF, [RFC 8785 — JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785).
10. NSA, [Quantum Key Distribution and Quantum Cryptography](https://www.nsa.gov/Cybersecurity/Quantum-Key-Distribution-QKD-and-Quantum-Cryptography-QC/).

*End of specification. All GIEN deployment claims remain proposed until backed by independently verifiable implementation evidence.*
