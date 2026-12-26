# GIEN Verification Service API and Authorization Contract

**Status:** Proposed interface; not implemented or deployed  
**Version:** 1.0.0  
**Companion:** `BACKEND_VERIFICATION_RECEIPT_CONTRACT.md`

## 1. Scope

This document defines the protected API boundary for requesting backend verification and reading its progress/result. The machine-readable OpenAPI contract is `contracts/verification-service.openapi.json`. The server-only TypeScript ports are `src/contracts/verificationService.d.mts`.

No server framework, runtime, database, queue, identity provider, issuer URL, or evidence source provider has been selected. These artifacts do not implement HTTP handlers, authentication middleware, token validation, durable storage, or evidence-state transitions.

## 2. Operations

| Method and path | Required scope | Behavior |
|---|---|---|
| `POST /v1/evidence/{evidenceId}/verification-requests` | `evidence:verify` | Queue a verification request for an immutable backend-held evidence revision; return 202 and a request ID. |
| `GET /v1/verification-requests/{requestId}` | `evidence:read` | Read request progress and a safe terminal outcome reference. |
| `GET /v1/evidence/{evidenceId}/verification` | `evidence:read` | Read the backend-derived evidence verification projection. |

There is intentionally no public endpoint to upload a receipt, call the receipt signer/verifier, set a verification status, or promote an evidence record. A receipt and derived state can only be produced by a trusted backend workflow.

## 3. Authentication

The API requires a bearer JWT access token. This is an OIDC-compatible token validation profile, not a choice of identity provider. At runtime, authentication middleware must verify:

- signature against a deployment-managed trusted key set and algorithm allow-list;
- issuer and audience against explicit deployment configuration;
- expiry, not-before, and issued-at time with configured clock-skew rules;
- subject, token identifier, token type, and authorized client identity;
- required scope for each operation.

Dynamic issuer/JWKS URLs from request data or from an untrusted token are prohibited. Provider discovery, issuer URLs, allowed audiences, and claim mappings remain `NOT_SELECTED / NOT_CONFIGURED`. The backend must fail closed on invalid tokens, unavailable trust configuration, or ambiguous issuer/key resolution.

## 4. Authorization contract

Authentication does not itself authorize access. The API must enforce resource-level authorization for every operation:

| Operation | Required authorization |
|---|---|
| Create verification request | `evidence:verify` scope plus resource permission for the requested evidence ID and verification policy. |
| Read request status | `evidence:read` scope plus ownership/tenant visibility of the request. |
| Read evidence projection | `evidence:read` scope plus resource permission for the evidence ID. |

Tenant context is derived only from validated issuer and principal claims through server-managed claim mapping. No body, path, or query parameter may override the principal's tenant context. To avoid resource enumeration, unauthorized and absent evidence records may be represented using the same not-visible response where required by policy.

The TypeScript `AuthenticatedVerificationPrincipal` is constructed by trusted authentication middleware. It is never deserialized directly from a browser request.

## 5. Request, revision, and idempotency semantics

A create request accepts only:

- `expectedEvidenceRevision`: an opaque concurrency token issued by the trusted evidence API;
- `policyId`: a reference to a policy already allow-listed by the backend.

The caller does not submit source record revision, digest value, digest algorithm, evidence bytes, tenant ID, issuer, receipt, verification outcome, or challenge nonce. The backend reads the exact immutable evidence record, calculates/verifies the content digest, and binds the eventual receipt to the actual source revision/digest it examined.

The required `Idempotency-Key` header is scoped to principal, evidence resource, operation, and normalized request fingerprint. Reuse with the same fingerprint returns the original request resource; reuse with a different fingerprint returns 409. This idempotency key is **not** the one-time nonce used by the receipt verification flow. A separate high-entropy challenge nonce must be issued and consumed atomically by the trusted verifier.

The expected revision is a concurrency precondition. A mismatch returns 412 and does not start verification. The API returns 202 only after durable request acceptance; it must not return a successful verification outcome synchronously merely because the request was queued.

## 6. Read projections

Request status is a read-only resource with states `QUEUED`, `RUNNING`, `COMPLETED`, or `FAILED`. A completed request includes a backend-derived outcome and receipt ID.

The evidence projection has the states `UNVERIFIED`, `VERIFIED`, `REJECTED`, `INDETERMINATE`, or `STALE`. A `VERIFIED` projection must be tied to a non-expired receipt that still binds to the active evidence revision, trusted signing key, and approved policy version.

All success and error responses on these protected operations MUST include `Cache-Control: no-store`. This prevents browsers, shared caches, and intermediaries from persisting tenant-scoped status or request metadata. The OpenAPI specification applies the same reusable response-header contract to every declared response, including authentication, authorization, conflict, throttling, and dependency errors.

The `Location` header and `statusUrl` in a `202` response MUST be the same-origin, root-relative API path `/v1/verification-requests/{requestId}` with a syntactically valid `vrq_` identifier. Absolute URLs, protocol-relative URLs, query strings, and fragments are not permitted. The backend derives this path from its issued request ID; clients must not treat a server-supplied absolute destination as trusted navigation.

Responses expose only receipt metadata (ID, issue/expiry, policy ID/version, audit reference). They do not return raw evidence, private key data, bearer tokens, raw scan output, or full receipt payload/signature by default.

## 7. Error semantics

Errors use `application/problem+json`. Relevant statuses are 400 malformed request, 401 unauthenticated, 403 forbidden, 404 not found/not visible, 409 idempotency conflict, 412 stale expected revision, 422 policy not allowed, 429 rate limit, and 503 required service unavailable. A service outage, unresolved check, or unavailable ledger must never yield `VERIFIED`.

## 8. Backend adapter obligations

A production adapter must provide the following capabilities before enabling state transitions:

1. Authentication adapter: JWT signature and claim validation against configured issuer/audience/key policy.
2. Authorization adapter: scope and evidence/resource checks, tenant isolation, no client-controlled identity fields.
3. Immutable evidence reader: read the exact revision by evidence ID and expected revision token.
4. Policy registry: resolve an approved immutable policy version and required check set.
5. Request/idempotency store: atomically reserve keys and reject fingerprint conflicts.
6. Verification orchestrator: run required checks and derive `VERIFIED`, `REJECTED`, or `INDETERMINATE`.
7. Challenge/replay store: issue and atomically consume verifier nonces; independently detect receipt ID reuse.
8. Signing and trust adapter: sign with server-held keys and verify against a trust store; key material never enters this API.
9. Append-only evidence ledger: atomically append receipt and verification event; support replay and audit reconstruction.
10. Projection service: derive current status and stale conditions from immutable receipt/event history.

The server must use durable transactional semantics for request acceptance, idempotency reservation, challenge consumption, receipt append, and event append. If atomicity cannot be established for a required operation, no success outcome is returned.

## 9. Isolation and integration test requirements

- Missing, malformed, expired, wrong-issuer, wrong-audience, invalid-signature, revoked-key, or insufficient-scope tokens fail closed.
- Principal A cannot request or read principal B's evidence or request, including across tenant boundaries.
- Client-supplied tenant, receipt, nonce, digest, source revision, and outcome fields are rejected as unknown request properties.
- Identical idempotent requests return the same request resource; same key with altered input returns 409.
- Expected revision mismatch returns 412 and no verifier job is enqueued.
- Verification request can be queued and polled without exposing raw evidence or scanner output.
- No API operation permits receipt submission or direct status mutation.
- Unavailable verifier, trust store, policy registry, evidence reader, or ledger cannot return `VERIFIED`.
- Replayed nonce or receipt ID, expired receipt, changed evidence revision, revoked key, or withdrawn policy prevents a `VERIFIED` projection.
- Audit replay reconstructs the same projection from the append-only receipts/events and pinned policy versions.

## 10. Release boundary

**NOT IMPLEMENTED / NOT ENABLED.** This contract does not add a backend process, framework, route handler, token validator, OIDC provider, queue, evidence store, verifier, signing key, receipt ledger, or production authorization configuration. The frontend continues to display its demonstrator evidence as unverified unless and until an authenticated backend service is separately implemented and accepted.
