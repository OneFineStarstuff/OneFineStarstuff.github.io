# GIEN PQC Signed Evidence Envelope Contract

**Artifact ID:** GIEN-PQC-SIGNED-EVIDENCE-ENVELOPE-001  
**Version:** 1.0.0  
**Work package:** WP-214  
**Status:** Proposed internal design contract  
**Target use:** Evidence integrity and provenance for GIEN-RSI-01 and related governance records

> **Fictional simulation notice.** GIEN and Omni-Sentinel are governance-simulation constructs. This contract is a proposed engineering design. The checked-in example is design-only, carries no digital signature, and is not evidence of an executed RSI study, an operational key, a deployed cryptographic control, or a production supervisory system.

## 1. Executive summary

WP-214 defines a versioned, machine-readable envelope for binding a governance statement to an exact evidence payload and its lineage. The contract separates five different questions:

1. **Content integrity:** Does the payload match the SHA-384 digest in the signed statement?
2. **Signer authenticity:** Does the signature verify under the referenced public key and an approved algorithm profile?
3. **Identity and authority:** Is that key bound to the asserted actor, organization, role, and permitted action?
4. **Time and lineage:** Is there independently verifiable time evidence and a valid predecessor chain?
5. **Retention:** Can an independent verifier read the stored object and establish the claimed retention state?

A passing JSON Schema check answers none of questions 2–5. A valid signature alone does not establish trusted time, WORM retention, signer authority, or release permission.

## 2. Scope and non-scope

### In scope

- JSON Schema Draft 2020-12 for the envelope structure.
- A versioned candidate profile registry for NIST post-quantum signature algorithms.
- An explicit canonical signing-input profile with domain separation.
- SHA-384 payload and parent-artifact digest fields.
- A provider-neutral verifier interface and fail-closed result model.
- Design-only example data and negative regression cases.
- Evidence boundaries for RSI records, including the GIEN-RSI-01 C1–C5 claim taxonomy.

### Out of scope

This package does not generate cryptographic keys, sign payloads, verify signatures, authenticate issuers, operate a PKI, configure an HSM/KMS, provision trusted time, anchor records externally, enforce object lock, execute RSI experiments, or grant deployment authority. The profile registry is not a production algorithm approval or a FIPS 140 validation claim.

## 3. Normative language and artifact status

The terms **MUST**, **MUST NOT**, **SHOULD**, and **MAY** express requirements within this proposed contract. They do not create a legal or standards obligation outside the project.

The status values in this package are intentionally limited to design and simulation states:

- `design_only`: no signature is present.
- `signed`: a signature object is structurally present; this value does not mean the signature has been verified.

The example fixture MUST remain `design_only`, its `signature` MUST remain `null`, and its key identifiers MUST remain explicit unconfigured sentinels.

## 4. Envelope structure

The schema is [GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json](GIEN_PQC_SIGNED_EVIDENCE_ENVELOPE.schema.json). The candidate signature allowlist is [GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json](GIEN_PQC_SIGNATURE_PROFILE_REGISTRY.json). The separate [key lifecycle schema](GIEN_PQC_KEY_LIFECYCLE.schema.json) defines future rotation, suspension, expiry, revocation, and destruction records.

| Element | Function | What it does not prove |
|---|---|---|
| `protected` | Pins domain separator, canonicalization, digest, signature family, parameter set, profile registry version, key ID, and public-key fingerprint | Key ownership, trust, or successful verification |
| `statement` | Binds issuer claim, subject, scope, study/record identifier, claim status, sequence, payload descriptor, parents, and purpose | That the issuer is genuine or authorized |
| `payload.digest` | Identifies exact payload bytes using SHA-384 | Payload availability or correctness |
| `signature` | Carries a detached signature value when the envelope is signed | Validity until a verifier checks it against the exact signing input and trusted key |
| `assurance_limitations` | Makes known limits explicit | Does not remove or cure those limits |

### 4.1 Payload digest

The payload digest MUST be SHA-384 over the exact byte sequence identified by the payload descriptor. The `byte_length` MUST match the bytes supplied to the verifier.

- `raw_bytes`: hash the supplied bytes exactly; do not normalize, transcode, or rewrite them.
- `RFC8785-JCS`: only for a JSON payload; serialize that JSON value using RFC 8785 JCS and hash the resulting UTF-8 bytes.

For an object-store record, the verifier MUST hash the bytes independently read back from the stored object, not merely trust a digest returned by the writer.

### 4.2 Parent and lineage digests

Each `parent_artifact_digests` entry identifies a parent artifact by SHA-384. A verifier MUST resolve each referenced parent, verify its integrity and signature under the applicable policy, and check the expected relationship and ordering. A list of hashes is not proof that parent records exist or form a valid chain.

## 5. Canonical signing input

The signature MUST cover the protected header and statement together. The detached signature field, verifier output, timestamp receipt, retention receipt, and external storage metadata are not part of this signing input.

The signing input is the following byte concatenation:

```text
UTF8(protected.domain_separator)
|| 0x00
|| UTF8(protected.signing_input_profile)
|| 0x00
|| UTF8(RFC8785_JCS(protected))
|| 0x00
|| UTF8(RFC8785_JCS(statement))
```

Where:

- `RFC8785-JCS` means the JSON Canonicalization Scheme defined by RFC 8785.
- Duplicate JSON object member names MUST be rejected before canonicalization; parsers MUST NOT silently collapse them.
- Implementations MUST reject invalid JSON, non-finite numbers, invalid Unicode, and inputs outside the JSON data model supported by RFC 8785.
- No additional Unicode normalization is implied. Follow RFC 8785 serialization rules exactly.
- The algorithm and parameter set are inside the protected header, so they are covered by the signature. A verifier MUST NOT accept an algorithm or parameter-set substitution.

The verifier MUST use the exact profile/version named in the envelope. It MUST NOT silently retry with alternate canonicalization, digest, algorithm, key, or legacy parsing rules.

The repository includes a [deterministic signing-input composition vector](examples/signing_input_vector_v1.json). It pins the canonical protected header, canonical statement, concatenated preimage, and SHA-384 digest for one constrained fixture whose keys and strings are ASCII and whose numeric values are non-negative integers. The regression validator checks only this restricted composition vector; Python's JSON serializer in that test is not a general RFC 8785 implementation. The vector contains no private key or signature and is not a FIPS known-answer test.

## 6. Signature profile registry

The registry lists candidate post-quantum signature profiles:

- **ML-DSA:** ML-DSA-44, ML-DSA-65, and ML-DSA-87 under NIST FIPS 204.
- **SLH-DSA:** the SHA2 and SHAKE parameter sets under NIST FIPS 205.

The registry is a project allowlist for design and validation, not a production selection. Every entry has `production_approved: false`. No single profile is selected as the deployment default.

**ML-KEM MUST NOT be used as a signature algorithm.** ML-KEM is a key-encapsulation mechanism for key establishment, not a digital-signature scheme. Key establishment, certificate authentication, and evidence signing are separate protocol functions. This contract does not define a hybrid TLS profile or certificate profile.

Falcon/FN-DSA and other non-listed or draft candidates are not admitted by this version's profile registry. A future addition requires a versioned change, standards-status review, interoperability evidence, independent cryptographic review, and explicit governance approval.

## 7. Key reference and identity binding

The `key_id` is a lookup reference, not proof of identity. The `public_key_fingerprint_sha384` is intended to identify the exact public-key encoding recorded in the separately governed key registry. The registry implementation MUST define and version that encoding before signed envelopes are accepted; the design-only fixture uses an all-zero sentinel and MUST NOT be interpreted as a real public-key fingerprint.

A production verifier would need to resolve and validate, independently of the envelope:

- the public key and its algorithm/parameter-set binding;
- the issuing identity and certificate or credential chain;
- the permitted actor role and action scope;
- key activation, expiration, suspension, rotation, and revocation;
- cryptographic module and key-custody evidence required by the relying policy.

Key possession does not imply organizational authority. An agent role string in a signed statement is an issuer claim until independently bound to an authenticated identity and authorization decision.


### 7.1 Key lifecycle and rotation contract

The machine-readable [GIEN PQC key lifecycle schema](GIEN_PQC_KEY_LIFECYCLE.schema.json) defines the future inventory and event record shape. It covers key creation, staging, activation, suspension, resumption, rotation, revocation, expiry, and destruction. Each event carries a monotonic sequence number, prior and resulting status, an actor-principal reference, an event-time claim, and an evidence reference. A rotation event MUST identify the related successor or predecessor key; key material itself MUST NOT be embedded in the registry.

Revocation records MUST include a claimed revocation time, a controlled reason code, and a separate evidence reference. Destruction records MUST point to destruction evidence. These fields remain claims until independently authenticated and verified against the responsible key service, identity provider, and evidence store. Claimed event times are not trusted timestamps. The structural schema does not enforce real-time revocation, prevent use of a revoked private key, establish key destruction, or validate an HSM/KMS control.

The checked-in [design-only key registry](examples/design_only_key_lifecycle_registry.json) has an empty `entries` array. Provider selection, key custody, identity binding, revocation service, and cryptographic module validation remain unconfigured or unassessed. Its empty state is intentional: no operational key is represented by WP-214.

## 8. Timestamp, retention, and verification receipts

Timestamp and retention receipts MUST remain separate evidence objects. They MUST bind to the digest of the finalized signed envelope and be independently authenticated by the corresponding service.

- A signer-provided `issued_at_claim` is not a trusted timestamp.
- A timestamp token or receipt MUST be checked against its trust chain, policy, nonce/request binding, and applicable time-source requirements.
- A storage receipt MUST identify the object, object version, retention mode, lock-until value, provider account or tenant, and receipt signer.
- WORM or immutable-retention status MUST NOT be asserted until an independent read-back verifies the object version and retention configuration. A storage API success response is insufficient.
- Verifier output MUST be stored separately from the signed envelope so that a later verifier can repeat the checks.

The envelope schema intentionally does not embed a mutable verification decision or a timestamp/retention assertion as if the evidence signer had authority to attest those independent services.

## 9. Provider-neutral verifier interface

A future verifier SHOULD expose an interface equivalent to:

```text
verify_evidence_envelope(
  envelope_bytes,
  payload_bytes_or_stream,
  key_registry_snapshot,
  identity_credential_bundle,
  profile_registry_version,
  verification_policy,
  optional_timestamp_receipt,
  optional_retention_receipt
) -> verification_result
```

The result SHOULD include independent sub-checks for:

- envelope parsing and schema validation;
- canonicalization and signing-input reconstruction;
- payload length and SHA-384 digest;
- signature validity and algorithm/parameter-set allowlisting;
- key-to-identity binding and key status at the relevant time;
- actor role and action authorization;
- parent resolution and lineage;
- trusted timestamp validity, when required;
- storage read-back and retention evidence, when required.

The overall outcome MUST be one of `ACCEPT`, `REJECT`, or `INDETERMINATE`. Missing evidence, unsupported profiles, stale/revoked keys, ambiguous identity, failed read-back, or unverifiable receipts MUST NOT be converted into acceptance. A cryptographic signature pass MUST remain distinguishable from an overall policy acceptance.

**Implementation state:** verifier interface specified; verifier implementation **NOT IMPLEMENTED**; cryptographic verification **NOT PERFORMED**.

## 10. RSI integration and separation of duties

For GIEN-RSI-01, the envelope can bind study registration, candidate lineage, execution accounting, independent evaluation, deviations, and human governance decisions. It MUST preserve the C1–C5 claim distinctions and MUST NOT convert a research claim into a production-safety claim.

The research agent MUST NOT possess signing credentials or be able to alter the verifier, key registry, evaluator, confirmatory datasets, release credentials, or prior evidence. The signing service MUST accept only a typed, policy-authorized request from an independently authenticated principal. The independent evaluator MUST NOT be the research agent or the candidate being evaluated.

A valid signature or complete lineage chain MUST NOT independently authorize model promotion or production deployment. Production authorization requires a separate governance workflow, risk assessment, independent assurance, and authorized human decision.

## 11. Privacy, security, and operational controls

- Minimize personal data in statements and issuer metadata. Prefer stable organization and role identifiers; pseudonymous identifiers remain personal data where re-identification is reasonably possible.
- Keep identity mapping and credential material outside publicly replicated evidence records.
- Apply access control, encryption in transit and at rest, retention schedules, and purpose limitation to evidence and metadata.
- Record key lifecycle events and profile-registry changes as separately attributable evidence.
- Preserve data-subject rights and retention/legal-hold procedures. Immutable storage does not remove GDPR obligations; any conflict requires documented legal and governance handling.
- Avoid placing secrets, private keys, tokens, raw personal datasets, or evaluator secret material in the envelope.
- Bound payload size, parent count, parser depth, and verification resource consumption to reduce denial-of-service risk.

## 12. Negative acceptance tests

The validator and regression tests MUST reject at least:

1. ML-KEM presented as a signature algorithm.
2. A parameter set that does not belong to the declared signature family.
3. A malformed or non-lowercase SHA-384 digest.
4. A payload descriptor with a byte length that does not match the bytes supplied to a real verifier.
5. A design-only envelope carrying signature bytes.
6. A signed-state envelope with a missing signature object.
7. An undeclared field that attempts to add self-approval or production authorization.
8. An unregistered profile, duplicate profile identifier, or registry entry that marks a profile production-approved without a versioned governance decision.
9. A canonicalization mismatch or duplicate JSON object member name.
10. A stale, revoked, unknown, or role-incompatible key.
11. A timestamp or retention receipt that does not bind to the finalized signed-envelope digest.
12. A missing parent, invalid chain order, or parent digest mismatch.

JSON Schema can test only structural cases. Payload hashing, duplicate-member detection, cryptographic signature checking, credential validation, timestamp verification, and storage read-back require executable verifier tests and independently controlled test material; those tests are not supplied as operational capability by this WP.

## 13. Governance ownership

| Role | Accountability |
|---|---|
| Evidence owner | Defines artifact purpose, classification, source bytes, and required lineage |
| Cryptographic service owner | Operates approved signing and verification components; controls key lifecycle |
| Identity/security owner | Maintains identity binding, role claims, revocation, and least privilege |
| Independent verifier | Reconstructs and verifies evidence without trusting producer assertions |
| Records/retention owner | Operates retention policy and provides independently readable receipts |
| RSI research owner | Registers study records and preserves experiment boundaries |
| Human governance authority | Makes separate research-promotion or release decisions |
| Internal assurance | Tests control design and evidence sufficiency; records limitations |

No single agent or service SHOULD control evidence creation, evaluation, signing, external retention, and release authorization.

## 14. Acceptance criteria

WP-214 is structurally acceptable for review when:

- the JSON Schema validates under Draft 2020-12;
- the example validates and remains explicitly design-only with `signature: null`;
- every registry profile maps consistently to a schema-allowed algorithm/parameter-set pair;
- ML-KEM is excluded from signature profiles;
- negative tests cover algorithm misuse, malformed digests, profile mismatch, design-only/signature-state mismatch, and unknown fields;
- the validator reports all cryptographic, identity, trusted-time, retention, and production-approval checks as not performed/not granted;
- documentation does not claim deployed signing, HSM/KMS, FIPS 140 validation, WORM, external anchoring, production authorization, or regulatory approval.

Passing these artifact checks is not a cryptographic conformance assessment or production acceptance.

## 15. Standards and technical references

- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>
- NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard* (SLH-DSA): <https://csrc.nist.gov/pubs/fips/205/final>
- NIST SP 800-227, *Recommendations for Key-Encapsulation Mechanisms*: <https://csrc.nist.gov/pubs/sp/800/227/final>
- RFC 8785, *JSON Canonicalization Scheme (JCS)*: <https://www.rfc-editor.org/rfc/rfc8785>
- RFC 9935, *Use of ML-KEM in X.509 Public Key Infrastructure*: <https://www.rfc-editor.org/rfc/rfc9935>

The standards above define cryptographic algorithms or supporting formats; this GIEN envelope contract is an application-level proposal. Algorithm conformance does not establish cryptographic module validation, trusted identity, WORM retention, operational assurance, or regulatory conformity.
