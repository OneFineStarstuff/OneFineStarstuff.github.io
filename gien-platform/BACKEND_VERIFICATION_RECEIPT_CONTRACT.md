# GIEN Backend Verification Receipt Contract

**Status:** Proposed backend contract; not implemented or production-enabled  
**Version:** 1.0.0  
**Scope:** Server-issued evidence verification receipts for the `gien-platform` demonstrator

## 1. Purpose and trust boundary

The verification receipt is an immutable, signed backend assertion about one exact evidence-envelope revision and content digest. It is not a client-submitted status flag, a source-authenticity guarantee by itself, or proof of durable retention.

The current frontend continues to create draft-only envelopes with `verification.status = UNVERIFIED`. No browser component may accept a receipt and promote an envelope. The schema and TypeScript declaration in this increment describe the interface only; no signing, key management, cryptographic verification, API endpoint, receipt store, or state-transition service is implemented.

## 2. Contract artifacts

- `schemas/verification-receipt.schema.json`: JSON Schema Draft 2020-12 shape contract.
- `src/lib/verificationReceipt.d.mts`: type-only TypeScript interface; contains no executable verifier.
- `tests/verificationReceiptSchema.test.mjs`: structural regression tests and an explicit browser-promotion guard.

The receipt is bound to `evidenceId`, `sourceSystemId`, `sourceRecordId`, `sourceRevision`, `digestAlgorithm`, and `digestValue`. Any mismatch with the immutable evidence envelope invalidates the receipt for that evidence record.

## 3. Signed payload and cryptographic requirements

The signed payload is the complete receipt object **excluding the `signature` property**. The signing service serializes that object using RFC 8785 JSON Canonicalization Scheme (JCS). The JWS protected header is also canonicalized with JCS.

The signing input is:

```text
BASE64URL(UTF8(JCS(protectedHeader))) + "." +
BASE64URL(UTF8(JCS(receiptWithoutSignature)))
```

The signature bytes are Base64URL-encoded without padding in `signature.signatureValue`. The protected header must contain:

- `alg`: an algorithm explicitly allow-listed by the deployment's cryptographic policy;
- `kid`: an identifier resolving to a trusted public key in the verifier's trust store;
- `typ`: exactly `GIEN-Verification-Receipt+JSON`.

The schema currently constrains the algorithm field to `EdDSA`, `ES256`, or `PS256` as an interface vocabulary. This is **not** a statement that any algorithm or key is configured or approved in deployment. The backend must enforce its allow-list, key type/curve/size, use, validity, revocation, rotation, trust domain, and issuer binding. Reject `none`, symmetric MAC algorithms, unknown critical headers, embedded keys, and key URLs supplied by the receipt. Private keys and signing secrets must never enter the browser, source repository, receipt, or logs.

The schema does not verify JWS signatures. A successful schema parse is only a structural precondition.

## 4. Replay, freshness, and audience controls

Before a verifier issues a receipt, it must create a server-side challenge with a high-entropy, single-use nonce and unique request ID. The receipt binds both values. The verifier must atomically consume the challenge and reject unknown, expired, already-consumed, or mismatched nonces. Receipt IDs must also be unique and replay-detected.

The verifier must require the exact expected audience, validate the issuer against a server-managed trust configuration, enforce `issuedAt < expiresAt`, enforce a deployment-configured maximum lifetime and clock-skew budget, and reject expired receipts. A proposed initial profile is a maximum five-minute receipt lifetime and at most 60 seconds of clock skew; both values require security-owner approval and must be configuration, not browser constants.

## 5. Verification policy semantics

The policy identified by `policyId` and `policyVersion` defines required checks, evidence requirements, acceptable evidence sources, and the treatment of `NOT_APPLICABLE`. The verifier must reject duplicate check IDs, missing mandatory checks, unrecognized policy versions, and checks whose evidence does not bind to the receipt's evidence revision.

The outcome is a policy-derived result, not a free-form assertion:

| Outcome | Minimum server-side semantics |
|---|---|
| `VERIFIED` | Receipt signature and trust chain valid; exact evidence binding; challenge and audience valid; all policy-required checks passed; no unresolved required check. |
| `REJECTED` | A mandatory check failed or the evidence binding is demonstrably invalid. The failure code and evidence are retained. |
| `INDETERMINATE` | Required evidence/check is absent, unavailable, inconclusive, expired, or cannot safely be evaluated. It must not be treated as a pass. |

A `NOT_APPLICABLE` check is acceptable only when the named policy version explicitly permits it. The service must calculate the outcome itself and must not trust the submitted `verification.outcome` field without recomputing it from the check evidence.

## 6. Evidence-state transition authority

The receipt and evidence record are separate objects. The receipt is immutable. Verification status is a backend-derived projection from the append-only receipt/event history.

```mermaid
stateDiagram-v2
  [*] --> DRAFT
  DRAFT --> VERIFIED: Trusted verifier accepts receipt
  DRAFT --> REJECTED: Mandatory check fails
  DRAFT --> INDETERMINATE: Required evidence unavailable
  VERIFIED --> STALE: Expiry, revision change, key/policy revocation
  REJECTED --> DRAFT: New verification attempt, new receipt
  INDETERMINATE --> DRAFT: New verification attempt, new receipt
```

Rules:

1. Only the trusted backend verification service may append a verification event.
2. No client request may set `VERIFIED`, `REJECTED`, or `INDETERMINATE` directly.
3. A retry creates a new receipt and event; it never mutates or deletes the previous receipt.
4. `STALE` is derived when a verified receipt expires, the bound source revision changes, its signing key is revoked, or the policy version is withdrawn.
5. `VERIFIED` does not change the evidence envelope's original `DRAFT` lifecycle or the source authority/permission fields unless separately assessed by an authorized service.
6. API responses expose the derived state with receipt ID, evaluated time, expiry, policy version, and a linkable audit reference. They must not expose private keys, raw credentials, sensitive source content, or unredacted scan output.

## 7. Proposed server-side sequence

```mermaid
sequenceDiagram
  participant API as GIEN Backend API
  participant V as Verification Service
  participant T as Trust Store
  participant E as Evidence Store
  participant L as Append-only Receipt Ledger
  participant UI as Browser UI

  API->>V: Request verification for immutable evidence ID
  V->>E: Read envelope and exact content revision
  V->>V: Issue one-time challenge
  V->>V: Execute policy-required checks
  V->>T: Resolve trusted signing key and policy
  V->>V: Sign canonical receipt payload
  V->>L: Append receipt and verification event
  L-->>API: Durable audit reference
  API-->>UI: Derived status and safe receipt metadata
```

This is a target interaction, not an existing running architecture.

## 8. Security, privacy, and operations requirements

- Authenticate service-to-service calls using workload identity and mutual TLS or an equivalent authenticated channel; authorize by explicit least-privilege scopes.
- Keep key material in an HSM/KMS or equivalent controlled signing service; restrict key administration and signing permissions separately.
- Treat trust-store updates, key revocations, policy changes, and receipt replay caches as security-sensitive, auditable operations.
- Minimize receipt data. Use stable references and reason codes rather than source contents, personal data, raw scanner output, or secrets.
- Apply purpose limitation, lawful-basis review, jurisdiction/transfer controls, retention schedules, deletion/hold rules, and access logging before any real personal data is processed. This document does not establish GDPR compliance.
- Define timeouts, idempotency, rate limits, back-pressure, key-service outage behavior, audit-ledger outage behavior, and safe fail-closed behavior. A verifier outage yields `INDETERMINATE`, not `VERIFIED`.
- Preserve receipt bytes, canonical payload hash, key ID, policy version, verifier build identity, append sequence, and audit references in controlled storage. Storage immutability and retention require separate technical tests and evidence.

## 9. Acceptance tests before enabling any transition

1. Valid signature, trusted issuer/key, exact audience, unexpired receipt, unused challenge, matching envelope revision/digest, and all required checks passing produce a backend-only `VERIFIED` event.
2. Tampered payload/signature, unknown/revoked key, unsupported algorithm, invalid trust domain, or embedded key is rejected.
3. Reused nonce, repeated receipt ID, wrong request ID, wrong audience, expiry, and excessive clock skew are rejected.
4. Evidence ID, source revision, digest algorithm, or digest value mismatch is rejected.
5. Missing, duplicate, failed, or unresolved mandatory checks cannot produce `VERIFIED`.
6. Verifier, policy, key, or ledger unavailability produces `INDETERMINATE` or no state change, never a pass.
7. Browser-supplied state changes are rejected by the backend authorization layer.
8. Retry creates a new receipt/event and preserves the full prior audit trail.
9. A verified receipt becomes stale on expiry, source-revision change, signing-key revocation, or policy withdrawal.
10. Audit replay reconstructs the same derived result from immutable receipts and policy versions.

## 10. Ownership and release gate

| Responsibility | Accountable owner | Evidence required |
|---|---|---|
| Receipt policy and required checks | Evidence assurance owner | Approved versioned policy and check catalogue |
| Signing keys and trust store | Security / cryptography owner | Key ceremony, HSM/KMS configuration, rotation and revocation test |
| Challenge, replay, and API authorization | Platform security owner | Threat model, integration tests, workload identity policy |
| Privacy and retention | Privacy / data governance owner | Purpose, legal basis, transfer, retention and deletion assessment |
| Ledger and custody | Platform operations owner | Durability, immutability, recovery and audit replay tests |
| State-transition release | Independent release approver | All acceptance evidence, rollback and incident runbooks |

**Release status remains NOT IMPLEMENTED / NOT ENABLED.** No receipt signer, verifier, trust store, backend API, production ledger, source connector, or verified-evidence status transition is delivered by this contract-only increment.


## 11. API boundary companion

The protected HTTP interface and authorization model are specified separately in `VERIFICATION_SERVICE_API_CONTRACT.md` and `contracts/verification-service.openapi.json`. The server-only port declarations are in `src/contracts/verificationService.d.mts`. These contracts define request submission and read-only status retrieval; they do not implement a server, authentication, signing, persistence, or state transitions.
