# vkFMv3 -> vkFMv4 Rotation Draft (CLASS_1, WP-136)

> FICTIONAL GOVERNANCE SIMULATION: GIEN, Omni-Sentinel, CFE-1.0, Protocol SGR-028,
> and every lever, quorum, and hash in this directory are simulated artefacts.
> Real-world frameworks (EU AI Act, DORA, SEC Rule 17a-4, NIST FIPS 203/204/205,
> SLSA v1.2, OpenSSF OMS, OSCAL 1.1.2, SR 26-2) are cited as design mappings only.

## Status: DRAFT, inert

This document is a proposal only. It changes no key material, no verifier pin,
and no policy input. Like the compendium template, it cannot satisfy a quorum.
Promotion requires the CLASS_1 quorum defined in `levers.yaml` (five-of-five
college quorum plus rotating devil's advocate review) and must ride the
single-lever cadence (I-1) as the T-CRYPTO track's one lever for its target
quarter.

## 1. Purpose and scope

Proposed lever ID `L-Q2027-Q2-01` (track T-CRYPTO, class CLASS_1): replace the
vkFMv3 verification-key fleet with vkFMv4 across the 52 RTEE nodes and the PQC
WORM ledger verifiers. Key schedules are constitutional scope under
`levers.yaml`, hence CLASS_1. One-change statement: "re-pin all verifier sets
from vkFMv3 to vkFMv4 in staged waves under dual verification."

## 2. Current state (sealed lineage, dossier-337, 2026-12-03)

vkFMv3 steady with no rotation debt outstanding (Identity & Keys domain GREEN,
51st consecutive window); NIST FIPS 203/204/205 primitives unchanged (ML-DSA-87
primary, Falcon-1024 high-throughput, SLH-DSA backstop); zero WORM ledger gaps;
kill-switch heartbeats 5/5, median 1.6 s.

## 3. Trigger conditions (any one)

- The scheduled crypto-agility window of the target quarter opens.
- vkFMv3 key-age threshold breach under the key-schedule manifest.
- A verified compromise or credible cryptanalytic advance against the deployed
  ML-DSA-87 / Falcon-1024 / SLH-DSA parameter sets.
- Explicit supervisory direction transmitted on a standing channel.

## 4. Staged transition plan

- **Stage 0, proposal freeze.** Draft promoted to a formal lever proposal;
  evidence bundle opened in the quarterly compendium (section 1).
- **Stage 1, quorum.** Five-of-five college quorum plus rotating devil's
  advocate review; WORM-recorded approval artefacts (I-5 chain-linked).
- **Stage 2, dual-verification shadow window.** vkFMv4 verifies in parallel;
  vkFMv3 remains authoritative. Zero verify failures permitted across the
  window; any failure denies the next stage (I-9).
- **Stage 3, staged cutover waves.** Wave 1 canary node set, wave 2 fifty
  percent, wave 3 full fleet 52/52. Kill-switch armed throughout (median
  1.6 s rollback to the prior wave's verifier pin).
- **Stage 4, retirement.** vkFMv3 retired; the rotation event is sealed as a
  WORM ledger event with its own frozen root, chain-linked to the window root
  (I-5), and recorded in the quarterly compendium seal block.

## 5. Invariant impact analysis

- **I-4 (hash format):** unchanged; all artefacts stay 0x-prefixed 64
  lowercase hex.
- **I-5 (chain-link):** every stage transition emits a chain-linked event.
- **I-9 (fail-closed):** any wave failure reverts the fleet to vkFMv3 as
  authoritative; absent or malformed quorum evidence denies promotion.
- **I-12 (monotonic):** dual verification strengthens the active control; the
  lever must not weaken any invariant to ship.
- **I-1 (one lever):** T-CRYPTO takes no other lever in the rotation quarter;
  2027-Q1 stays T-CRYPTO NO-OP while L-Q2027-Q1-01 runs on T-POLICY.

## 6. Rollback

Mechanical revert per wave: re-pin the affected verifier sets to vkFMv3 and
seal the revert event. The revert path is bounded and rehearsed inside the
rotation window only; outside the window it re-enters as a fresh lever.

## 7. Quorum and evidence plan

Required artefacts, all inside the quarterly compendium (template sections
1-6): key-schedule manifest hash, dual-verification shadow-window transcripts,
per-wave attestation records, WORM ledger event hashes for every stage
transition, the college quorum record, and the devil's advocate report.

## 8. Timeline proposal (target quarter 2027-Q2)

Proposal freeze 2027-04-05, quorum deadline 2027-04-12, shadow window
2027-04-15 to 2027-05-15, waves 2027-05-18 to 2027-06-12, retirement seal
2027-06-19, decision inside the 2027-Q2 exit session. Explicitly out of scope
for 2027-Q1 per I-1.

## 9. Open questions

- Falcon-1024 high-throughput path compatibility under the shadow window load.
- gVisor overhead delta (3.6% nominal baseline) during dual verification.
- SLH-DSA backstop cutover order relative to the primary/high-throughput waves.

## 10. Classification

CLASS_1 per `levers.yaml` (key schedules). This draft ships as a document so
that no gate can read it as policy input; the Rego encodings in `policies/`
remain the only executable governance surface in this directory.
