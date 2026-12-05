GIEN and Omni-Sentinel Post-Quantum Cryptography Standards
Addendum

| Field | Value |
| --- | --- |
| Document ID | OMNI-ADD-PQC-001 |
| Work package | WP-151 |
| Edition | 1.0, 2026-12-05 |
| Status | NORMATIVE ADDENDUM, engineering appendix layer, CLASS_1, PUBLIC-SIM |
| Suite design | OMNI-DOC-SUITE-001 (WP-141), P3 depth per Q4 |
| Operator notes | OMNI-DRB-MON-001 (WP-145) section 5 |
| Owner | GIEN Supervisory Automation Cell (fictional) |

> Fictional simulation notice. All applications of the standards
> below to GIEN, Omni-Sentinel and Sentinel v2.4, and every
> algorithm choice, root, key and metric attributed to them, are
> fictional simulated constructs with placeholder values. The
> standards themselves (NIST FIPS 203/204/205, SP 800-208, NIST
> IR 8547 draft) are real and are cited for context only. No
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

- NIST finalized three post-quantum standards in August 2024:
  FIPS 203, ML-KEM, a module-lattice key-encapsulation
  mechanism; FIPS 204, ML-DSA, a module-lattice digital
  signature scheme; and FIPS 205, SLH-DSA, a stateless
  hash-based signature scheme based on SPHINCS+. All three
  derive from the NIST post-quantum cryptography project.
- A Falcon-derived signature standard (FN-DSA) remains in
  draft. Additional signature candidates continue through
  evaluation rounds.
- SP 800-208 covers stateful hash-based signatures (LMS,
  XMSS), suitable for firmware and code signing where state
  management is feasible.
- NIST transition guidance (IR 8547, draft) sets a direction of
  deprecating quantum-vulnerable classical algorithms around
  2030 and disallowing them around 2035. Sector timelines also
  exist, for example the US CNSA 2.0 suite for national
  security systems.

## 3. Algorithm profiles and parameter sets (REAL-CITATION,
sizes per the published FIPS specifications)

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
establishment (classical plus ML-KEM) during transition; use
dual or composite signatures where accepted; protect long-lived
confidentiality first (harvest-now-decrypt-later risk); keep
stateful schemes out of general use; pin and checksum verify
implementations.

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
- Wave 4, 2031-2035: classical-only paths removed, aligned with
  the IR 8547 draft direction.

Note: the simulation uses Falcon-1024 before FN-DSA
finalization; this is fictional early adoption and is labeled
as such. In a real program, wait for the published standard.

## 5. Application to the fictional platform (all [FICTIONAL])

- pqc_worm_logger: writes a PQC Merkle-DAG to immutable storage
  with S3 Object Lock in compliance mode; one frozen root per
  dossier window, chain-linked to the prior root; roots are
  0x-prefixed and exactly 64 lowercase hex characters; each
  window carries one signature block per algorithm. Domain
  separation binds the window id, the artefact list and the
  prior root into every signed transcript.
- Attestation: RTEE/TEE/TPM/vTPM measured-boot chains report
  PCR_MATCH, and the fictional attestation keys are PQC-bound so
  evidence survives a harvest-now-attack-later style audit
  challenge.
- VoiceCommander emergency stop: commands are signed and carry
  monotonic counters, so a replayed stop or start is rejected;
  the arm/confirm two-step flow is separate from signature
  verification and is never bypassed by it.
- zkML: the proof systems themselves are not post-quantum;
  the simulation mitigates by hash-committing statements and
  sealing commitments into the PQ-signed ledger, so a later
  quantum adversary cannot forge past commitments.
- Google Workspace integrations: export packages carry the
  manifest hash in the description field; watermark coverage is
  verified before transmission.

## 6. Operator checks (bridge to the runbook)

Per window: signature blocks present and verifying; root length
rule (0x, 64 lowercase hex); chain continuity against the prior
root; Object Lock state unchanged in compliance mode. A failure
in any check is L3 fail-closed per runbook B-03.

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
