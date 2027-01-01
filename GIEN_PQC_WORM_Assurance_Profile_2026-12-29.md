<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN PQC WORM Assurance Profile — Draft v0.2 (2026-12-31)</title>
<abstract>Draft v0.2 defines a target sealing and verification profile for RSI assurance evidence and corrects the implementation inventory. The repository contains a legacy local HMAC demonstration and a separate in-memory ML-DSA-65 software test harness. Neither implements Kafka persistence, S3 Object Lock, hardware key custody, hybrid Ed25519 plus ML-DSA signatures, SLH-DSA root anchoring, ML-KEM transport, or a production Merkle-DAG. A branch-only correction now binds local retention metadata into the test harness's signed payload; until independently validated and merged, it is not a main-branch control. This is a fictional-programme specification, not a certification, legal opinion, or regulatory attestation.</abstract>
<content>

# GIEN PQC WORM Assurance Profile (Draft v0.2)

> **DRAFT — FICTIONAL PROGRAMME, WITH AN HONEST IMPLEMENTATION BOUNDARY.** This profile specifies a target assurance architecture. It separately inventories the legacy local HMAC demo and the in-memory ML-DSA-65 software test harness. Neither constitutes a deployed WORM service or an implemented hybrid PQC architecture. Nothing created by either local harness is production WORM, independently validated cryptographic evidence, or a regulatory attestation.
> **DRAFT — FICTIONAL PROGRAMME, WITH AN HONEST IMPLEMENTATION BOUNDARY.** This profile specifies a target assurance architecture. It separately inventories the legacy local HMAC demo and the in-memory ML-DSA-65 software test harness. Neither constitutes a deployed WORM service or an implemented hybrid PQC architecture. Nothing created by either local harness is production WORM, independently validated cryptographic evidence, or a regulatory attestation.

## 1. Document control

| Field | Value |
|---|---|
| Document ID | GIEN-PQC-WORM-ASSURANCE-PROFILE-2026-12-29 |
| Version / status | 0.2 — DRAFT for engineering and supervisory review; not adopted |
| Date | 2026-12-31 |
| Governed by | `GIEN_RSI_Assurance_Specification_2026-12-29.md` (draft v0.1) Sections 3 and 5; `GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md` (draft v0.2) §5.3, §6.4 |
| Companion standards | `GIEN_PQC_STANDARDS_ADDENDUM.md` (algorithm profiles, REAL-CITATION sections); `pqc_worm_logger.py` (legacy HMAC simulation); `governance_artifacts/kafka/pqc_worm_logger_v2.py` (local ML-DSA-65 software test harness) |
| Related documents | Daily dossier chain sealing convention (frozen Merkle root chain-linked per window); `GIEN_RSI_Pilot_Pre_Registration_DRYRUN_L0_2026-12-28.md` §8 |
| Work package | WP-215 (allocated at dispatch) |
| Classification | Fictional GIEN / Omni-Sentinel governance programme draft; no compliance claim |

## 2. Implementation boundary (observed code vs target specification)

The following inventory distinguishes source code on the repository's `main` branch from target architecture requirements. It is not a runtime deployment inventory.

| Aspect | Observed repository implementation | Target requirement specified here |
|---|---|---|
| Legacy logger | Root `pqc_worm_logger.py`: local JSON output, SHA-384 digesting and a demo HMAC-SHA512 placeholder; no remote object-lock service | Persistent audit transport and storage with independently verifiable write/read/retention receipts |
| Newer logger harness | `governance_artifacts/kafka/pqc_worm_logger_v2.py`: local in-memory Python batches, ML-DSA-65 software signatures, SHA-256 previous-batch linkage; no Kafka/S3 client or durable persistence | Hybrid signatures, versioned evidence envelopes, durable event delivery, and independently verified archive |
| Retention | On `main`, the v2 retention dictionary is local metadata and was not included in its signed payload; a tamper test reproduced a false `VERIFIED` result. A feature-branch change now signs this metadata, but is not yet part of `main` | Cloud-enforced Object Lock in compliance mode, policy-controlled retention, legal hold, readback, and provider-side receipts |
| Key custody | v2 generates a key pair in process; there is no durable key registry, managed key provider, hardware root of trust, rotation service, or revocation proof | HSM/KMS-backed key generation and custody, dual control, rotation, revocation, and independently bound identity |
| Signature profile | v2 exercises ML-DSA-65 only. The code does not implement Ed25519 dual signing, SLH-DSA root signing, or ML-KEM key establishment | Explicitly versioned hybrid migration profile; ML-KEM only for key establishment, ML-DSA/SLH-DSA for signatures |
| Merkle structure | A SHA-256 previous-batch hash link; not a Merkle tree or Merkle-DAG | Merkle-DAG or tree with canonical leaves, deterministic root construction, root signing, and chain anchoring |
| Trust status | Local software tests only; no production trust label or independently verifiable service attestation | `production-sealed` only after external verification, key identity, trusted time, retention, and lineage checks pass |

The main-branch retention-binding defect was confirmed by a regression test on 2026-12-30: changing `retain_until` did not make `verify_chain()` fail. A feature-branch correction places the retention object inside the canonical local signing payload and reconstructs it during verification. This is a narrow local integrity correction, not evidence of cloud retention enforcement. The feature branch also marks the current local harness as insufficient to satisfy the full OSCAL `cry-02` control. The branch remains subject to CI and review.

No upgrade from either local harness to the target architecture may be claimed until each production requirement has implementation evidence, negative testing, independent verification, and the relevant operational records. A test passing in process must never be treated as proof of a storage, identity, hardware, or organisational control.

## 3. Algorithm and hash conventions (standardised vs target profiles)

| Role | Algorithm / parameter set | Standardisation status | Repository implementation boundary |
|---|---|---|---|
| Primary signature target | ML-DSA-87 | FIPS 204 (published) | Not implemented in the current local harness; v2 tests ML-DSA-65 |
| Local signature test | ML-DSA-65 | FIPS 204 family | Exercised by the local `dilithium-py` software test harness; this does not establish FIPS 140 module validation or production key custody |
| High-throughput signature candidate | Falcon-1024 / FN-DSA | Selected for NIST standardisation as FIPS 206; the FIPS 206 publication remains in development | Not production-approved or implemented by the local harness |
| Backstop signature target | SLH-DSA-SHA2-256s | FIPS 205 (published) | Not implemented by the local harness |
| Key establishment / transport | ML-KEM-768 or ML-KEM-1024, selected by security/performance assessment | FIPS 203 (published) | A KEM is for establishing shared keys, not a digital-signature algorithm; not implemented by the local logger |
| Record digest target | SHA-384 | FIPS 180-4 | The legacy and v2 logger code paths have their own local digest constructions; do not infer profile conformance from this target |
| Local batch linkage | SHA-256 previous-batch digest | General hash function; local code convention | Not a Merkle-DAG and not proof of durable or external anchoring |
| Signature field convention | `0x` + 96 hex | GIEN placeholder convention only | Never interpret placeholder bytes as a real ML-DSA, SLH-DSA, or Falcon signature |

FIPS 203 specifies ML-KEM, a key-encapsulation mechanism for shared-secret establishment. FIPS 204 specifies ML-DSA, and FIPS 205 specifies SLH-DSA digital-signature schemes. These roles must not be interchanged. NIST has selected Falcon for standardisation as FIPS 206, but the standard remains in development; do not treat Falcon-1024 as an already published FIPS signature standard.

The algorithm names above describe either published standards or future-state candidates. They do not attest to the cryptographic strength, correctness, certification status, side-channel resistance, or validation status of a particular library or deployment. The exact provider, module, version, implementation validation, key sizes, encoding, hybrid negotiation and downgrade protections must be recorded before operational use.

## 4. Key custody and rotation — target requirements, not observed deployment

The following requirements are design targets. No active vkFMv3 rotation service, HSM/KMS-backed custody, production signer, or enclave-bound evidence signer was verified in the repository deployment.

- Generate and hold private signing keys within an approved HSM/KMS or equivalent managed hardware boundary under documented dual control; never place private keys in source control, images, browser bundles, or unprotected environment variables.
- Keep a key registry containing immutable identifiers, algorithm/profile, public-key fingerprint, owner/principal, provider reference, activation and expiry dates, permitted uses, status, rotation history, revocation evidence, and destruction evidence. Never store private key material in this registry.
- Bind signer identity to the workload identity and the relevant TEE/TPM attestation only after the attestation verifier and trust roots are independently configured and tested.
- Require documented rotation, suspension, compromise response, revocation propagation, and re-anchoring procedures. Record each transition in a separately verifiable evidence stream.
- Treat key compromise, untrusted time, failed attestation, unavailable revocation status, or failed retention readback as fail-closed conditions for use of the affected evidence.

The current repository harness generates ephemeral in-process key material for tests. It has no durable key registry or external identity. A public-key fingerprint printed by a local process is not proof of trusted identity, custody, or attestation.

## 5. Target sealing procedure (not yet implemented)

1. **Canonicalise.** Serialize the evidence record with deterministic content ordering (sorted keys, fixed encoding, UTC timestamps); record the canonicalisation version.
2. **Digest.** Compute the SHA-384 digest of the canonical form.
3. **Merkle-DAG insert.** Insert the record into the window's DAG; the per-window root covers every record sealed in the window.
4. **Sign.** Produce ML-DSA-87 (primary), Falcon-1024 (high-throughput), and SLH-DSA (backstop, on the root) signatures. All three are required for a production seal; the simulation stores placeholders.
5. **Chain-link.** Record the prior window's frozen root in the sealing record; the root plus chain link is what makes the sequence tamper-evident.
6. **Commit to WORM.** Write the sealed batch to Object Lock storage in compliance mode with the retention period from the applicable privacy plan; the retention cannot be shortened.
7. **Label and log.** Stamp `trust_label`, sealing-service attestation (PCR set), sealing service version, and the archive pointer into the record and the assurance claim's evidence pointer.

## 6. Target verification procedure (not yet implemented)

- **Record check:** recompute the SHA-384 digest of the canonical form and compare to the stored digest; any mismatch voids the record.
- **Signature check:** verify all three signatures against the custody chain; verify the root countersignature.
- **Chain check:** walk the chain links from the current root back to the anchored root of the campaign registration; a broken link fails the whole window.
- **Lock check:** confirm Object Lock retention is intact and the compliance-mode flag is set.
- **Freshness check:** confirm quote age and window boundaries match the claim's evaluation window.
- Failure of any check is fail-closed: the affected evidence is unusable for gate decisions until re-sealed under an approved correction procedure.

## 7. Trust assumptions and failure modes

| Assumption | Consequence if false |
|---|---|
| HSM key custody holds | Sealing is forgeable; all windows signed under the key must be re-anchored |
| Object Lock compliance mode is enforced by the storage layer | Retention can be bypassed; WORM property fails |
| Canonicalisation is deterministic and versioned | Digests are not reproducible; verification degrades to best-effort |
| Clock source is trusted and monotonic | Window boundaries and quote-age claims are unreliable |
| Sealing service attestation (PCR set) is trustworthy | A tampered sealer could sign false digests |

Every artifact states its actual mechanism and these assumptions; claims must not exceed what the implemented mechanism supports (plan §5.3 and the assurance specification's honesty rules).

## 8. Application to the RSI pilot

- Campaign registrations, run manifests, harness digests, provenance-ledger audits, red-team reports and external-assurance reports are sealed per Sections 5–6 before their assurance claims (A1/A2/A3) are entered in the evidence readiness register.
- The dry-run registration `PREREG-DRYRUN-P0-L0-001` and its changelog header used the simulation-tier conventions; production campaigns re-seal under this profile with `trust_label = production-sealed` only after Section 2's production column is implemented.
- The daily dossier chain's sealing convention (frozen 96-hex SHA-384 root (legacy dossier display uses 64 hex) chain-linked per window, 26 artefacts, SHA-384 across the trio) is the reference pattern for window roots.

## 9. Version history

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-12-29 | Initial PQC WORM assurance profile: implementation boundary for `pqc_worm_logger.py`, algorithm and hash conventions, key custody, canonical sealing and verification procedures, trust assumptions, and pilot application |
| 0.2 | 2026-12-31 | Corrected logger inventory; distinguished local in-memory ML-DSA-65 test harness from target hybrid/WORM design; clarified non-implemented key custody, persistence and retention; updated algorithm standardisation states |

*This is a fictional governance simulation with simulated data; all identifiers, digests and signatures are placeholders for a fictional GIEN planetary governance mesh and Omni-Sentinel stack.*

</content>
