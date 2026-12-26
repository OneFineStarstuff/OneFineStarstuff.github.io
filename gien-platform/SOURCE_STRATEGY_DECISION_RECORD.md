# GIEN Source Strategy — Decision Record

**Status:** OPEN — NOT SELECTED  
**Decision owner:** Product / architecture owner  
**Canonical frontend:** `gien-platform`  
**Authentication direction:** OIDC  
**Evidence priority:** Provenance first  
**Record version:** 1.0.0  
**Last updated:** 2026-12-24

## 1. Decision statement

No source-system strategy has been selected. The GIEN demonstrator must therefore remain in the following state:

- `strategyStatus = NOT_SELECTED`
- `connectorStatus = NOT_CONFIGURED`
- `ingestionEnabled = false`
- source-system, endpoint, credential, health-check, and synchronization references remain null.

This is an explicit architecture decision state, not a failed connection and not an invitation to infer a provider. No source vendor, repository, object store, telemetry platform, vector database, or ingestion service is approved by this record.

The machine-readable contract is `schemas/source-registry.schema.json`. The runtime metadata validator is `src/lib/sourceRegistry.mjs`. The validator checks configuration shape and state transitions only; it is not an authentication service, connector health probe, privacy review, authorization decision, or evidence verifier.

## 2. Decision scope

The future strategy must support the following distinct source classes without conflating their trust models:

1. **Authoritative external references:** public laws, standards, regulator publications, and official technical documentation.
2. **Internal governance records:** approved policies, risk assessments, model inventories, committee decisions, and audit records.
3. **Operational telemetry:** application, model, RAG, infrastructure, and security-event measurements.
4. **Cryptographic and attestation evidence:** signed build records, key/certificate metadata, TPM/TEE measurements, ledger receipts, and retention proofs.

A source may be technically reachable while its content is stale, incomplete, unauthorized for the intended purpose, or unverified. Source connectivity and evidence trust must remain separate state dimensions.

## 3. Candidate integration patterns — evaluation only

| Pattern | Appropriate use | Principal evaluation questions |
|---|---|---|
| Read-only API connector | Authoritative references and metadata | Is there a stable API, versioning, provenance, rate-limit and change history? |
| Governed document repository | Internal policies and records | Can access controls, document versions, retention, legal holds and deletion be enforced? |
| Object-store ingestion | Large document and evidence archives | Are object versioning, checksum validation, retention locks and access logs available? |
| Telemetry/event pipeline | High-volume operational measurements | Are event time, ingest time, schema evolution, replay, ordering and loss detection explicit? |
| Hybrid source federation | Multiple independently governed source classes | Can each source retain its own trust, jurisdiction, retention and failure boundaries? |

No option is ranked or selected. A decision requires evidence from the target service, a realistic proof of concept, and an approved operating model.

## 4. Selection criteria and hard gates

A candidate must be assessed against all of the following before approval:

- **Authority and integrity:** identifiable source owner, canonical source identifier, version or revision, content identity, change detection, and reproducible retrieval.
- **Authorization:** least-privilege read scopes, OIDC/workload identity where supported, role separation, secret-manager references, and auditable administrative changes.
- **Privacy and lawful processing:** documented purpose, controller/processor roles, lawful basis assessment, data minimization, special-category-data handling where relevant, retention/deletion rules, data-subject-rights process, and transfer restrictions.
- **Security:** TLS certificate validation, server-side endpoint allowlisting, egress controls, SSRF-resistant URL resolution, malware/content scanning, safe parsing, quarantine, and no browser-held source credentials.

Endpoint references in the demonstrator contract must be HTTPS URLs without embedded userinfo, query strings, or fragments. Credentials belong only in opaque secret-manager references. This frontend check does not resolve DNS, enforce a hostname allowlist, prevent DNS rebinding, or authorize network egress; those controls must be implemented and tested by the future server-side adapter.

- **Freshness and lineage:** source publication time, source version, observed time, retrieved time, processing time, freshness deadline, parent/derived record links, and explicit stale/unavailable outcomes.
- **Availability and performance:** measured latency distribution, expected throughput, rate limits, retry/backoff, idempotency, outage behavior, recovery-point expectations, and replay limits.
- **Retention and evidence custody:** lifecycle policy, deletion behavior, legal holds, object/version retention, exportability, auditability, and proof of retention configuration.
- **Operability:** accountable service owner, on-call route, change management, incident notification, cost model, support level, regional availability, and exit/migration plan.

Any unresolved legal authority, credential exposure, inability to identify source versions, or inability to enforce retention and deletion is a rejection or explicit hold condition for that source class.

## 5. Target architecture after approval

The intended logical flow is a reference design, not a deployed system:

```mermaid
flowchart LR
  A[Approved source systems] --> B[Server-side source adapters]
  B --> C[Source registry and policy checks]
  C --> D[Ingestion quarantine]
  D --> E[Content validation and privacy scanning]
  E --> F[Immutable provenance envelope]
  F --> G[Evidence store and lineage index]
  G --> H[RAG / supervisory applications]
  F --> I[Audit and verification services]
  J[OIDC identity and policy] --> B
  J --> C
  J --> G
```

The browser must never hold source credentials or directly ingest privileged internal records. Source adapters must run behind a server-side trust boundary. Quarantine must precede indexing and downstream retrieval.

## 6. Minimum evidence envelope

Every ingested object should eventually carry, at minimum:

- immutable evidence identifier and schema version;
- source-system identifier, source record identifier, canonical non-secret locator, and source version/ETag;
- observed, retrieved, processed, and sealed timestamps in canonical UTC;
- media type, byte length, and content digest with an explicit algorithm identifier;
- source authority, license/permission status, permitted purpose, and jurisdiction/transfer classification;
- data classification, privacy scan result, redaction status, and retention policy reference;
- parent/derived artifact references and transformation/tool versions;
- verification state, verification method, receipt identifier, and failure reason;
- lifecycle state kept separate from provenance state.

A digest is not a signature. A signature is not proof that the source is authoritative. A WORM storage setting is not proof that a particular record was successfully retained. Each assertion requires its own inspectable evidence.

### 6.1 Demonstrator implementation boundary — 2026-12-24

The demonstrator now defines a draft-only envelope contract in `schemas/evidence-envelope.schema.json`, with a runtime constructor and validator in `src/lib/evidenceEnvelope.mjs`. The constructor captures source revision and locator, observed/retrieved/processed timestamps, media type and byte length, a supplied SHA-256 or SHA-384 digest value, privacy classification and purpose, jurisdiction, retention-policy reference, and parent/derivation lineage.

The constructor fixes source authority and permission to `NOT_ASSESSED`, privacy scanning to `NOT_RUN`, redaction to `NOT_ASSESSED`, verification to `UNVERIFIED`, and lifecycle to `DRAFT`. It rejects caller-supplied verification or lifecycle promotions and returns a detached, deeply frozen metadata object.

The in-memory lineage snapshot validator checks uniqueness, parent closure, cycle absence, and parent-before-child processing chronology. To bound client-side validation work, it rejects snapshots above 10,000 envelopes or 100,000 total parent references; it never truncates a snapshot and reports it as valid. Larger evidence collections must be partitioned by a trusted service into complete lineage-closed snapshots before this helper is used.

This is a metadata contract only. The digest is validated for syntax and length but is **not calculated from content bytes**. The implementation does not fetch a source, ingest or quarantine an object, perform malware/PII scanning, make a lawful-basis decision, enforce a retention policy, calculate a Merkle root, validate a signature, provide durable storage, or prove WORM behavior. A trusted backend must independently perform those operations and issue authenticated verification receipts before any verified state is introduced.

## 7. Operational state model

| State | Meaning | Permitted behavior |
|---|---|---|
| `NOT_SELECTED` | No source strategy approved | No connector configuration or ingestion |
| `NOT_CONFIGURED` | Strategy is absent or connector setup has not begun | No ingestion |
| `CONFIGURATION_REQUIRED` | Strategy is selected and connector metadata is present, but connection checks are not complete | No ingestion |
| `CONNECTED` | Connector readiness metadata and timestamps are present | Does not imply content trust; ingestion still requires server-side policy authorization |
| `UNVERIFIED` | Invalid, contradictory, or incomplete metadata | Fail closed; no ingestion |

The frontend's `CONNECTED` label is descriptive connector readiness only. A backend must independently authenticate the workload, test connectivity, enforce source authorization, and validate each retrieved record. In the v1 demonstrator, `ingestionEnabled` is a fixed `false` invariant for every registry state; `CONNECTED` never authorizes or activates ingestion. A future server-side ingestion controller must make its own authenticated policy decision and expose any operational state through a separate read-only projection. It must not trust browser-supplied registry fields.

## 8. Ownership and approval gates

| Workstream | Accountable role | Required evidence |
|---|---|---|
| Source strategy | Product / architecture owner | Signed decision record and selected source class |
| Data access and OIDC | IAM / platform security owner | Identity flow, scope matrix, secret reference, access test |
| Privacy and retention | Privacy / data governance owner | Purpose, lawful basis, retention, deletion and transfer assessment |
| Connector implementation | Platform engineering owner | Adapter tests, timeout/retry behavior, allowlist and SSRF controls |
| Evidence integrity | Security / assurance owner | Reproducible digest, signature verification, lineage and custody tests |
| Release approval | Independent release approver | CI evidence, test report, risk acceptance and rollback plan |

The source strategy decision cannot be considered closed by an engineering commit alone.

## 9. Acceptance criteria for the next implementation increment

1. The schema parses as JSON Schema Draft 2020-12 and its default matches `DEFAULT_SOURCE_REGISTRY`.
2. Unknown fields, raw credentials, invalid endpoints, malformed timestamps, and contradictory connector states fail closed.
3. No ingestion job can be enabled by browser state or by a registry label alone.
4. Every ingested record receives a stable evidence identifier, content digest, source version, timestamps, and lineage.
5. A source can be quarantined without losing the original object or its provenance context.
6. Privacy and authorization checks run before indexing, retrieval, export, or model context construction.
7. Tests demonstrate stale, unavailable, altered, unauthorized, and malformed-source behavior.
8. The operator can replay a sealed evidence record from source reference to derived output.

## 10. Explicit non-goals

This decision record does not select a provider, provision storage, configure OIDC, issue credentials, connect telemetry, ingest data, establish GDPR compliance, validate a regulatory control, or certify a cryptographic or retention mechanism. Those activities require their own implementation and evidence.


### 6.2 Backend verification receipt contract — 2026-12-24

A proposed server-issued receipt interface is specified in `BACKEND_VERIFICATION_RECEIPT_CONTRACT.md` and `schemas/verification-receipt.schema.json`. It binds a receipt to an exact evidence ID, source record revision, digest algorithm/value, issuer, audience, one-time request challenge, verification policy/version, check results, freshness interval, and a JWS signature representation over RFC 8785 canonical JSON.

The contract is **not an implementation**. It provides no signer, key store, trust configuration, signature verification, nonce service, backend API, append-only receipt ledger, or evidence-state transition. The frontend's draft-only envelope remains `UNVERIFIED`. Any future state projection must be backend-derived from a trusted receipt and append-only event history. See the receipt contract for issuer/key trust, algorithm allow-listing, replay protection, exact evidence binding, policy semantics, stale-state derivation, privacy requirements, acceptance tests, and release ownership.
