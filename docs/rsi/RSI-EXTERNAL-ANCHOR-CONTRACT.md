# GIEN-RSI-01 — External Chain-Head Anchor Contract (WP-207)

> **FICTIONAL GOVERNANCE SIMULATION.** GIEN and Omni-Sentinel are project constructs. This document specifies a provider-neutral integration boundary. It is not a deployed anchoring service, verified WORM configuration, independent assurance, or regulatory approval.

## Purpose and scope

WP-207 defines how a verified RSI evidence-registry head could be anchored outside the repository's administrative boundary. The goal is to make silent history replacement, rollback, and forked chain histories detectable by an independent reviewer.

The current package remains **design-only**. No storage provider, anchor service, timestamp authority, signing service, or OIDC issuer has been selected or configured. The companion readiness fixture deliberately records that state. No receipt or deployed control is asserted.

The contract extends WP-206; it does not replace the local SHA-384 hash chain. A hash chain alone does not provide identity, signature, trusted time, retention, or independent custody.

## Trust model and control plane

A future implementation must separate at least four authorities:

1. **Registry writer** — appends records and emits a canonical chain-head statement.
2. **Signing authority** — signs the statement through a managed key service. Private keys must never be accessible to research agents or stored in the evidence repository.
3. **External anchor and retention authority** — stores the signed statement and receipt under a separately administered account or tenant boundary, with versioning and provider-enforced retention controls.
4. **Independent verifier** — uses a distinct identity and administrative boundary to read the anchor back and verify the chain, signature, timestamp, and retention evidence.

OIDC federation is the intended identity pattern, but issuer, subject mapping, audience, scopes, and trust relationships remain unconfigured. Receipt fields carry identity references only; they must not carry bearer tokens, secrets, private keys, or direct personal identifiers.

## Canonical chain-head statement

The statement binds the external anchor to an exact registry head:

- registry identifier and monotonically increasing sequence;
- current record SHA-384 and the prior anchor-receipt digest (or null for the first anchor);
- statement issuance time;
- digest algorithm and the defined canonicalization profile.

The current registry uses canonical JSON with sorted object keys, compact separators, UTF-8 encoding, and rejection of non-finite numbers. A future implementation must publish test vectors and preserve exact canonicalization semantics across languages before relying on cross-service digest agreement.

A digest is not encryption and does not prove that the underlying research claim is true. It binds a verifier to the exact bytes and registry position that were anchored.

## Required anchor protocol

1. **Freeze:** read and validate the local chain; produce a statement for the current head. Reject a missing, malformed, or non-monotonic chain.
2. **Sign:** sign the canonical statement through a managed signing service. Record the algorithm profile, key identifier and version, pseudonymous workload identity issuer/subject/audience, and signing time. Keep key material outside the repository.
3. **Timestamp:** obtain independently verifiable trusted-time evidence. A local machine timestamp alone is insufficient.
4. **Persist:** store the statement and signed receipt as append-only, versioned objects under a separate administrative boundary. Map provider-specific retention settings to a declared policy; a label such as "immutable" is not proof that retention lock is active.
5. **Read back:** retrieve the exact stored object version through an independent verifier identity. Verify the statement digest, signature, timestamp evidence, retention evidence, and receipt digest.
6. **Advance:** accept an anchor only when the external receipt is verified and its sequence is greater than the prior accepted sequence. Repeating the same sequence and same digest must be idempotent. The same sequence with a different digest, a lower sequence, a stale head, or a fork must be rejected and quarantined.

## Receipt contract

[RSI-EXTERNAL-ANCHOR.schema.json](RSI-EXTERNAL-ANCHOR.schema.json) defines the provider-neutral readiness record and future receipt envelope. A future receipt binds the exact statement and digest; provider, tenant, resource, object-version, and region references; signature and pseudonymous workload identity claims; trusted timestamp evidence; retention policy and lock evidence; and independent read-back verification of the observed head.

The checked-in [external_anchor_readiness.json](examples/external_anchor_readiness.json) is a design-only fixture. Its receipt is null by design. The validator rejects changing its lifecycle state or component states to imply that a provider, identity, deployment, anchor, signing key, timestamp authority, retention policy, or verification has been configured.

## Failure and recovery semantics

| Condition | Required disposition |
|---|---|
| Signature, timestamp, receipt, or retention proof invalid | Reject receipt; preserve the input and record a verification failure. |
| Same sequence with a different digest | Treat as a fork; quarantine the registry lineage and require independent investigation. |
| Anchor sequence regresses or expected head is stale | Reject; do not overwrite the previously accepted anchor. |
| External storage unavailable or read-back fails | Fail closed for promotion; any bounded retry must follow explicit policy. |
| Key rotation or identity trust changes | Require a versioned key/identity transition record and independent verification before accepting new receipts. |
| Retention evidence missing or policy cannot be mapped | Treat retention as unverified; do not claim WORM or immutable custody. |

No repair process may silently rewrite an earlier anchor or replace the prior chain head. Recovery must preserve both the failed attempt and subsequent remediation evidence.

## Privacy and retention

Anchor only the minimum metadata needed to bind registry history: identifiers, sequence numbers, cryptographic digests, pseudonymous workload identity references, and verification receipts. Do not place raw datasets, prompts, model weights, credentials, secrets, or direct personal identifiers in the anchor statement.

Before selecting a storage location and retention period, the implementing organization must assess data residency, access controls, retention purpose, deletion obligations, legal holds, and applicable privacy requirements. A storage lock does not by itself establish GDPR compliance or override applicable data-protection obligations.

## Deployment decisions still open

- storage/anchor provider and independent account boundary;
- OIDC issuer, audience, subject mapping, and service scopes;
- signing service, key custody, crypto-agility profile, rotation, and revocation;
- trusted timestamp authority and validation root;
- provider-specific retention mode, region, duration, and independent evidence;
- independent verifier ownership and recovery authority;
- retry, outage, key-compromise, rollback, and fork incident procedures.

The project has not selected a data source or provider. The design must remain vendor-neutral and must not be represented as deployed.

## Acceptance tests before deployment

A real adapter must demonstrate, in an isolated non-production environment:

- deterministic statement bytes and digest across supported implementations;
- signature validity and rejection after any statement mutation;
- independent timestamp validation and rejection of invalid or unavailable time evidence;
- read-back of the exact object version and independent retention-lock verification;
- idempotent duplicate submission for the same sequence and digest;
- rejection of conflicting same-sequence digests, lower sequences, rollback, and forks;
- separate writer, signer, anchor administrator, and verifier identities;
- failure-closed promotion gating when any required proof is absent;
- key rotation, revocation, restore, outage, and recovery tests with evidence preserved.

Passing these tests would establish only the behavior of the tested adapter and environment. It would not establish certification, production suitability, or regulatory compliance without a separately scoped assurance process.
