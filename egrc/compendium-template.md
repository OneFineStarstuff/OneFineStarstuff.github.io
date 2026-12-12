# EGRC Quarterly Evidence Compendium — TEMPLATE (v1.0, WP-131)

> FICTIONAL GOVERNANCE SIMULATION: GIEN, Omni-Sentinel, CFE-1.0, Protocol SGR-028,
> and every lever, quorum, and hash in this directory are simulated artefacts.
> Real-world frameworks (EU AI Act, DORA, SEC Rule 17a-4, NIST FIPS 203/204/205,
> SLSA v1.2, OpenSSF OMS, OSCAL 1.1.2, SR 26-2) are cited as design mappings only.

This file is the reusable skeleton for the quarterly evidence compendium required
by EGRC v1.0. One compendium is sealed per quarter per the One Decision
directive, at the compendium seal date (2027-Q1: 2027-03-25), and it is the
sole evidence input to the exit decision session (2027-Q1: 2027-03-29 to
2027-03-31).

Usage: copy this file to `egrc/compendia/<QUARTER>.md` (for 2027-Q1,
`egrc/compendia/2027-Q1.md`) at the start of the quarter and fill every
field. A compendium submitted to the exit session with any placeholder
unfilled denies exit fail-closed (I-9). The template itself is inert: it is a
document, not a policy input, and never satisfies a quorum.

Filling rules (enforced by `policies/egrc_fail_closed.rego` at any gate that
reads the compendium):

- Every hash is 0x-prefixed with exactly 64 lowercase hex characters (I-4).
  The all-zero values below are placeholders and MUST be replaced at seal time.
- Every Merkle root is chain-linked to the immediately prior frozen root (I-5).
- Evidence values are transcribed only from sealed daily dossiers. Values for
  unobserved windows are never invented or backfilled.
- Each referenced daily dossier is transmitted on all four standing channels
  (GitHub, Google Drive pair, Notion Closing Summary, Knowledge baseline).

## 0. Quarter identity

| Field | Value |
| --- | --- |
| Quarter | <QUARTER> |
| Proposal freeze date | <YYYY-MM-DD> |
| Quorum deadline | <YYYY-MM-DD> |
| Arm and promote date | <YYYY-MM-DD> |
| Compendium seal date | <YYYY-MM-DD> |
| Exit decision session | <YYYY-MM-DD> to <YYYY-MM-DD> |
| Prior compendium Merkle root | 0x0000000000000000000000000000000000000000000000000000000000000000 |

## 1. Lever record (One Lever, I-1)

Exactly one row per track. A track with no armed lever this quarter records
"NO-OP (no lever armed)" and still requires an exit decision.

| Track | Lever ID | Class | One-change statement | Arm evidence hash | Quorum artefacts (hashes) | Revert path |
| --- | --- | --- | --- | --- | --- | --- |
| T-CORE | <L-ID or NO-OP> | <CLASS_3/2/1> | <one sentence> | 0x0000000000000000000000000000000000000000000000000000000000000000 | <hash list> | <mechanical revert> |
| T-EVID | <L-ID or NO-OP> | <CLASS_3/2/1> | <one sentence> | 0x0000000000000000000000000000000000000000000000000000000000000000 | <hash list> | <mechanical revert> |
| T-CRYPTO | <L-ID or NO-OP> | <CLASS_3/2/1> | <one sentence> | 0x0000000000000000000000000000000000000000000000000000000000000000 | <hash list> | <mechanical revert> |
| T-POLICY | <L-ID or NO-OP> | <CLASS_3/2/1> | <one sentence> | 0x0000000000000000000000000000000000000000000000000000000000000000 | <hash list> | <mechanical revert> |

## 2. Evidence bundle (per track)

- Daily dossier lineage: GIEN-DOSSIER-<YYYY-DDD> through GIEN-DOSSIER-<YYYY-DDD>
  (<N> sealed dossiers this quarter).
- Root chain: first root 0x0000000000000000000000000000000000000000000000000000000000000000,
  last root 0x0000000000000000000000000000000000000000000000000000000000000000,
  <N> links, chain-link verified per adjacent pair: YES/NO (I-5).
- Panel replay records: windows <list>, checks <N> per window, bit-identical:
  YES/NO per window.
- Weekly aggregation figures (Saturday editions): <transcribed series, from
  sealed dossiers only>.

## 3. Invariant attestation

One row per invariant I-1 through I-14 as defined in the EGRC v1.0 design
artefact, each with a status and an evidence pointer. Rows for the six
policy-encoded invariants must cite the policy file that encodes them.

| Invariant | Status (HELD / VIOLATED) | Evidence pointer | Notes |
| --- | --- | --- | --- |
| I-1 (single lever, `policies/egrc_single_lever.rego`) | HELD | <pointer> | |
| I-4 (hash format, `policies/egrc_fail_closed.rego`) | HELD | <pointer> | |
| I-5 (chain-link, `policies/egrc_fail_closed.rego`) | HELD | <pointer> | |
| I-9 (fail-closed, `policies/egrc_fail_closed.rego`) | HELD | <pointer> | |
| I-10 (classification, `policies/egrc_classification.rego`) | HELD | <pointer> | |
| I-12 (monotonic, `policies/egrc_monotonic.rego`) | HELD | <pointer> | |
| I-2, I-3, I-6, I-7, I-8, I-11, I-13, I-14 (per design artefact) | HELD | <pointer each> | |

Any VIOLATED status forces exit option REJECT for the affected track.

## 4. Deviations and break-glass ledger

| ID | Date | Severity (Tier-1 / Tier-2) | Owner | Remediation deadline | Re-verification |
| --- | --- | --- | --- | --- | --- |
| <DEV-ID> | <YYYY-MM-DD> | <Tier> | <owner> | <YYYY-MM-DD> | <step> |

Any Tier-1 deviation, or more than three Tier-2 deviations without an owner,
deadline inside the next quarter, and re-verification step, forces exit option
REJECT. Any break-glass usage forces at least CONDITIONALLY ACCEPT.

## 5. Exit decision record

- Option: ACCEPT / CONDITIONALLY ACCEPT / REJECT (one per track; a quarter
  ending without a sealed decision defaults to REJECT).
- Tier-1 criteria result: PASS / FAIL per criterion.
- Quorum proof: <artefact hashes, replayable, WORM-recorded>.
- Decision hash: 0x0000000000000000000000000000000000000000000000000000000000000000.
- Transmission record: GitHub PR <number and merge sha>; Google Drive pair
  <companion id> / <pdf id>; Notion page <id and exact title>; Knowledge
  baseline <bullet reference>.

## 6. Seal block

- Compendium Merkle root: 0x0000000000000000000000000000000000000000000000000000000000000000.
- Chain-linked to prior compendium root (section 0): YES/NO.
- Signatures: ML-DSA-87 0x0000000000000000000000000000000000000000000000000000000000000000,
  Falcon-1024 0x0000000000000000000000000000000000000000000000000000000000000000,
  SLH-DSA 0x0000000000000000000000000000000000000000000000000000000000000000.
- Artefact count: <N>.
