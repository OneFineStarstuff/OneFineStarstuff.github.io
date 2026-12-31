<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN PQC WORM Assurance Profile — Draft v0.1 (2026-12-29)</title>
<abstract>Sealing and anchoring profile for RSI assurance evidence under the GIEN RSI Assurance Specification (draft v0.1). It fixes the algorithm trio and hash conventions for evidence sealing (ML-DSA-87 per FIPS 204, Falcon-1024, SLH-DSA per FIPS 205, SHA-384 digests, 96-hex Merkle roots (legacy dossier display uses 64 hex), 96-hex signature placeholders), defines the canonical sealing and verification procedures, states the key-custody and rotation model, and, in line with the repository's evidence-honesty conventions, draws an explicit line between the current local simulation logger `pqc_worm_logger.py` (demo HMAC-SHA512, no cloud lock, no real signatures) and the production requirements (S3 Object Lock in compliance mode, FIPS-validated modules, real PQC signatures, a true Merkle-DAG). It is a fictional-programme specification for expert review: not a certification, not legal advice, and its simulated values are not cryptographic evidence.</abstract>
<content>

# GIEN PQC WORM Assurance Profile (Draft v0.1)

> **DRAFT: FICTIONAL PROGRAMME, WITH AN HONEST IMPLEMENTATION BOUNDARY.** This profile specifies how RSI assurance evidence is sealed. The only logger that exists in this repository today is a clearly labelled local simulation; Section 2 states exactly what it does and does not do. Nothing sealed by it is production WORM, FIPS-validated cryptography, or regulatory evidence.

## 1. Document control

| Field | Value |
|---|---|
| Document ID | GIEN-PQC-WORM-ASSURANCE-PROFILE-2026-12-29 |
| Version / status | 0.1 - DRAFT for expert and supervisory review; not adopted |
| Date | 2026-12-29 |
| Governed by | `GIEN_RSI_Assurance_Specification_2026-12-29.md` (draft v0.1) Sections 3 and 5; `GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md` (draft v0.2) §5.3, §6.4 |
| Companion standards | `GIEN_PQC_STANDARDS_ADDENDUM.md` (algorithm profiles, REAL-CITATION sections); `pqc_worm_logger.py` (simulation logger, honestly labelled); `GIEN-PQC-ASSURE-001` (`docs/specifications/GIEN_POST_QUANTUM_CRYPTOGRAPHIC_ASSURANCE_SPEC.md`, PR #431); `GIEN-RSI-CRYPTO-BIND-001` (`docs/specifications/GIEN_RSI_CRYPTOGRAPHIC_ASSURANCE_BINDING_SPEC.md`, PR #431) |
| Related documents | Daily dossier chain sealing convention (frozen Merkle root chain-linked per window); `GIEN_RSI_Pilot_Pre_Registration_DRYRUN_L0_2026-12-28.md` §8 |
| Work package | WP-215 (allocated at dispatch) |
| Classification | Fictional GIEN / Omni-Sentinel governance programme draft; no compliance claim |

## 2. Implementation boundary (what exists vs what is specified)

| Aspect | Current repository state | Production requirement specified here |
|---|---|---|
| Storage | `pqc_worm_logger.py` writes local JSON batches with simulated lock metadata | Immutable object storage with Object Lock in compliance mode (no root bypass, no shortened retention), versioning on, replication to a second jurisdictional partition |
| Integrity tag | Demo HMAC-SHA512 with a default "demo-only" key | Real PQC signatures produced by FIPS-validated modules; keys in HSM-backed custody |
| Digest semantics | Flat canonical batch digest, explicitly "not a Merkle tree" | True Merkle-DAG over evidence records with per-window frozen roots |
| Signature scheme | None (placeholder labels only) | ML-DSA-87 primary, Falcon-1024 high-throughput, SLH-DSA backstop (Section 3) |
| Trust label | Every artifact carries `trust_label = simulation` | `trust_label = production-sealed` only after Section 5 verification passes on the production stack |

No upgrade of the simulation to the production column may be claimed in any artifact until the production controls exist and pass Section 5 verification. Re-labeling simulation output is a red-line violation under the assurance specification.

## 3. Algorithm and hash conventions (REAL-CITATION profiles)

| Role | Algorithm / parameter set | Standardisation status | Notes |
|---|---|---|---|
| Primary signature | ML-DSA-87 | FIPS 204 (published) | Highest-margin lattice signature; 2,592 B public key, 4,627 B signature |
| High-throughput signature | Falcon-1024 | NIST-selected; standardisation in progress | Compact signatures for high-volume sealing; use gated on final standard publication |
| Backstop signature | SLH-DSA-SHA2-256s | FIPS 205 (published) | Hash-based, most conservative assumptions; applied to roots and to Falcon-anchored batches |
| Record digest | SHA-384 | FIPS 180-4 | Digest of the canonicalised record or artifact |
| Window root | SHA-384-based Merkle-DAG root, rendered as `0x` + 96 hex (legacy dossier display uses 64 hex) | Convention of the dossier chain | One frozen root per evaluation window; roots chain-link to the prior root |
| Signature field | `0x` + 96 hex | Dossier-chain placeholder convention | In simulation artifacts this is a placeholder, never a real signature |

Rationale for the trio: ML-DSA-87 for margin, Falcon-1024 for size-constrained high-throughput sealing, SLH-DSA as a hash-based fallback whose security reduces to well-studied assumptions. The addendum's size-growth warnings (handshakes, certificate chains, log records) apply to the production design.

## 4. Key custody and rotation

- vkFM (virtual key-and-functional-modelling) rotation runs in steady state on vkFMv3; rotation events are themselves evidence records, sealed in the same window as they occur.
- Production private keys for the trio are generated and held in HSMs under dual control; no signing key exists in any repository, image or environment variable. The simulation logger's environment-sourced demo key is never used outside `trust_label = simulation` artifacts.
- Root-of-trust: window roots are countersigned by the SLH-DSA backstop key; the signing chain anchors to TEE/TPM attestation of the sealing service (PCR_MATCH at seal time is recorded as part of the sealing record).
- Compromise response: key compromise freezes the affected sealing lane (fail-closed), triggers the incident process, and requires re-sealing of the affected windows under a new key with a changelog entry in the affected campaigns' threshold logs where gate evidence is re-anchored.

## 5. Sealing procedure (canonical)

1. **Canonicalise.** Serialize the evidence record with deterministic content ordering (sorted keys, fixed encoding, UTC timestamps); record the canonicalisation version.
2. **Digest.** Compute the SHA-384 digest of the canonical form.
3. **Merkle-DAG insert.** Insert the record into the window's DAG; the per-window root covers every record sealed in the window.
4. **Sign.** Produce ML-DSA-87 (primary), Falcon-1024 (high-throughput), and SLH-DSA (backstop, on the root) signatures. All three are required for a production seal; the simulation stores placeholders.
5. **Chain-link.** Record the prior window's frozen root in the sealing record; the root plus chain link is what makes the sequence tamper-evident.
6. **Commit to WORM.** Write the sealed batch to Object Lock storage in compliance mode with the retention period from the applicable privacy plan; the retention cannot be shortened.
7. **Label and log.** Stamp `trust_label`, sealing-service attestation (PCR set), sealing service version, and the archive pointer into the record and the assurance claim's evidence pointer.

## 6. Verification procedure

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

*This is a fictional governance simulation with simulated data; all identifiers, digests and signatures are placeholders for a fictional GIEN planetary governance mesh and Omni-Sentinel stack.*

</content>
