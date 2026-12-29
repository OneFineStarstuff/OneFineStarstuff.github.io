# GIEN and Omni-Sentinel Post-Quantum Cryptography Standards Addendum

| Field | Value |
| --- | --- |
| Document ID | OMNI-ADD-PQC-001 |
| Work package | WP-151 |
| Edition | 1.2, 2026-12-30 |
| Status | NORMATIVE ADDENDUM, engineering appendix layer, CLASS_1, PUBLIC-SIM |
| Suite design | OMNI-DOC-SUITE-001 (WP-141), P3 depth per Q4 |
| Operator notes | OMNI-DRB-MON-001 (WP-145) section 5 |
| Owner | GIEN Supervisory Automation Cell (fictional) |

> Fictional simulation notice. All applications of the standards
> below to GIEN, Omni-Sentinel and Sentinel v2.4, and every
> algorithm choice, root, key and metric attributed to them, are
> fictional simulated constructs with placeholder values. The
> standards themselves (NIST FIPS 203/204/205, SP 800-208, NIST
> IR 8547 final) are real and are cited for context only. No
> endorsement, no legal advice, and no claim of compliance is
> made or implied.

## 1. Purpose and scope

This addendum is the engineering-appendix (P3) treatment of
post-quantum cryptography for the suite: standardization status,
algorithm profiles and parameter sets, migration strategy, and
the fictional application to the GIEN/Omni-Sentinel/Sentinel
v2.4 platform. It complements the operator-level notes in the
runbook (section 5) and the vkFMv4 rotation draft under egrc/.

## 2. Standardization status (REAL-CITATION)

- NIST finalized three post-quantum standards on 13 August 2024:
  FIPS 203, ML-KEM, a module-lattice key-encapsulation mechanism;
  FIPS 204, ML-DSA, a module-lattice digital-signature scheme;
  and FIPS 205, SLH-DSA, a stateless hash-based signature scheme
  based on SPHINCS+.
- Falcon-derived FN-DSA is not one of the final FIPS 203, 204 or
  205 standards. NIST's additional-signature evaluation continues;
  IR 8610 (14 May 2026) reports on the second round. Do not label
  Falcon-1024 a final NIST FIPS primitive or production-approved
  successor without a separately applicable standard and policy.
- SP 800-208 covers stateful hash-based signatures (LMS and XMSS)
  for specialized use cases where state management is feasible.
- NIST IR 8547 reached final status on 27 October 2026. It is the
  current NIST transition reference. Use its final guidance and
  relevant sector direction; do not cite the superseded draft as
  the current publication or treat a draft-era 2030/2035 shorthand
  as a universal private-sector deadline.
- NIST CSWP 39 update 1 on crypto-agility is final (29 June 2026).
  NIST SP 800-227 on key-encapsulation mechanisms is final
  (18 September 2025). These references should inform inventory,
  protocol agility, algorithm policy and migration testing.

## 3. Algorithm profiles and parameter sets (REAL-CITATION)

| Algorithm | Parameter set | Public key | Signature or ciphertext | Character |
| --- | --- | --- | --- | --- |
| ML-KEM (FIPS 203) | ML-KEM-768 | 1,184 B | ciphertext 1,088 B, shared secret 32 B | balanced default KEM |
| ML-KEM (FIPS 203) | ML-KEM-1024 | 1,568 B | ciphertext 1,568 B, shared secret 32 B | highest margin |
| ML-DSA (FIPS 204) | ML-DSA-65 | 1,952 B | signature 3,309 B | balanced default signature |
| ML-DSA (FIPS 204) | ML-DSA-87 | 2,592 B | signature 4,627 B | highest margin signature |
| SLH-DSA (FIPS 205) | SLH-DSA-SHA2-128s | 32 B | signature 7,856 B | conservative, slow, small key |
| SLH-DSA (FIPS 205) | SLH-DSA-SHA2-256s | 64 B | signature 29,792 B | most conservative |

Selection notes: ML-DSA is fast with moderate signature size;
SLH-DSA trades size and speed for the most conservative security
assumptions (hash-based only); ML-KEM replaces classical key
transport with encapsulation. Size growth drives protocol work:
handshakes, certificate chains and log records all grow.

## 4. Migration strategy

Real best practice (REAL-CITATION): build a cryptographic
inventory; design for crypto-agility; adopt hybrid key
establishment where protocol and policy support it; use approved
signature profiles; protect long-lived confidentiality first;
manage stateful schemes only where state protection is reliable;
pin and checksum-verify implementations; and test downgrade,
interoperability, failover and recovery.

Fictional application to the platform (all [FICTIONAL],
placeholder schedule):

- Wave 1, 2026: ledger seals already sign with three schemes
  (ML-DSA-87, Falcon-1024, SLH-DSA) so every window root carries
  independent signature diversity.
- Wave 2, 2027: vkFMv3 to vkFMv4 key-schedule rotation, lever
  L-Q2027-Q2-01, PROPOSED and inert until five-of-five college
  quorum (egrc/drafts/vkfm-v4-rotation-draft.md).
- Wave 3, 2028-2030: hybrid TLS termination on the supervisory
  bus, PQC-capable HSM for root keys, attestation keys bound to
  PQC.
- Wave 4, 2031-2035: proposed internal target to remove classical-
  only paths where applicable standards, sector direction, risk,
  vendor support and approved policy require it. This is a
  program planning horizon, not a universal NIST deadline.

Note: the simulation uses Falcon-1024 before FN-DSA
finalization; this is fictional early adoption and is labeled
as such. In a real program, wait for the published standard.

## 5. Application to the fictional platform (all [FICTIONAL])

- Target-state pqc_worm_logger: a proposed PQC Merkle-DAG in
  immutable storage with S3 Object Lock, one frozen and chain-linked
  root per dossier window, canonical serialization, domain
  separation, verifiable inclusion/consistency proofs and
  independently verified signature blocks.
- Current repository implementations, which must be distinguished:
  - pqc_worm_logger.py writes local JSON artifacts, computes a
    canonical SHA-384 batch digest (not a Merkle tree), and creates
    a demo HMAC-SHA512 tag marked SIMULATED_NOT_PQC. It does not
    connect to S3, configure or verify Object Lock, create a
    Merkle-DAG, or generate a FIPS PQC signature.
  - governance_artifacts/kafka/pqc_worm_logger_v2.py generates real
    ML-DSA-65 (FIPS 204) signatures via dilithium-py over canonical
    batch payloads and verifies them against an in-memory hash
    chain. It runs locally only: it does not connect to S3 or Kafka,
    verify provider-side Object Lock (retention fields are modelled
    metadata), create a Merkle-DAG, or implement hybrid, ML-KEM or
    SLH-DSA profiles. A green local verification is not production
    WORM, key-custody or operational evidence.
  - The monitor and regression tests explicitly preserve these
    limitations. Do not describe current local files as production
    WORM or PQC evidence.
- Target-state root and signature records must be verified from
  real implementation outputs and must not be populated from
  simulation fixtures. SHA-384 digests are 96 hexadecimal
  characters; a 96-hex digest is not a 64-hex root, and a bare
  digest is not a Merkle root.

- Attestation: RTEE/TEE/TPM/vTPM measured-boot chains report
  PCR_MATCH, and the fictional attestation keys are PQC-bound so
  evidence survives a harvest-now-attack-later style audit
  challenge.
- VoiceCommander emergency stop: commands are signed and carry
  monotonic counters, so a replayed stop or start is rejected;
  the arm/confirm two-step flow is separate from signature
  verification and is never bypassed by it.
- zkML: proof-system security must be assessed separately from
  ledger signature security. Pairing-based SNARK assumptions
  are not automatically post-quantum. A PQ signature over a
  commitment protects the authenticity of that signed record
  under the signature scheme; it does not make the proof system,
  witness, source data or statement quantum resistant or true.
- Google Workspace integrations: export packages carry the
  manifest hash in the description field; watermark coverage is
  verified before transmission.

## 6. Operator checks (bridge to the runbook)

Target-state checks per window: signature blocks present and
verifying; root is 0x-prefixed, 64 lowercase hex; chain
continuity against the prior root; Object Lock state unchanged
in compliance mode. In the target state, a failure in any check
is L3 fail-closed per runbook B-03's future-production path. In
the current local simulation, failures follow B-03's local
trigger and actions (preserve the artifact, mark the check
failed, stop claiming success, run regression tests) and are not
production evidence. The legacy `merkle_root` field is a 96-hex
SHA-384 batch digest, not a production root.

## 7. Verification and change control

- This addendum is updated by the work package that changes a
  cryptographic decision or a standardization fact it cites.
- One work package per PR; branches start fresh from main.
- Racing note 2026-12-05: open PRs #326 to #330 claim WP-146 to
  WP-150; they remain untouched, so this addendum took WP-151.
  Main HEAD at branch time: d25b3951 (WP-149).

*All applications to GIEN, Omni-Sentinel and Sentinel v2.4 in
this addendum are fictional simulated constructs with
placeholder values. NIST FIPS 203/204/205, SP 800-208 and the
transition guidance are real standards cited for context only,
with no implication of compliance or endorsement.*
