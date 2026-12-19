# CI Trust and Knowledge Backbone Plan, Edition 2

| Field | Value |
| --- | --- |
| Document ID | OMNI-PLAN-CIB-002 |
| Work package | WP-153 |
| Edition | 2.0, 2026-12-06 (Edition 1: WP-137 via WP-143) |
| Status | NORMATIVE PLAN ADDENDUM, CLASS_1, PUBLIC-SIM |
| Base plan | GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md |
| Suite design | OMNI-DOC-SUITE-001 (WP-141) |
| Owner | GIEN Supervisory Automation Cell (fictional) |

> Fictional simulation notice. GIEN, Omni-Sentinel, Sentinel v2.4,
> CFE-1.0, Protocol SGR-028, the GIEN treaties, and every gate,
> lever and metric attributed to them are fictional simulated
> constructs with placeholder values. The EU AI Act and DORA are
> real regulations cited with EUR-Lex sources validated on
> 2026-12-06; mappings are illustrative, are not legal advice,
> and imply no compliance or endorsement. No live measurements
> are presented.

## 1. Purpose and scope

Edition 2 extends the Edition 1 backbone plan (deep research,
timeline mapping, target architecture, one-lever-per-quarter
roadmap) with four additions: a validated authoritative source
register, a repository gap analysis grounded in the current
state of main and the register of record, six named CI/CD gates
with owners, and the constitutional architecture recommendations
for the fictional epochs 2026-2035 and 2035-2100+. It does not
restate Edition 1; where the two differ, Edition 2 governs.

Operating cadence, quoted verbatim as the strategic maxim:
"One decision. One quarter. One lever. Guard the Invariants.
Honor the Quorum. Transmit the Proof. The future is verifiable.
Let’s get to work."

## 2. Authoritative source register (validated)

| Source | Validation (2026-12-06) | Use |
| --- | --- | --- |
| EU AI Act, Regulation (EU) 2024/1689: https://eur-lex.europa.eu/eli/reg/2024/1689/oj | EUR-Lex title "Regulation - EU - 2024/1689 - EN - EUR-Lex" | REAL-CITATION, obligation mapping |
| DORA, Regulation (EU) 2022/2554: https://eur-lex.europa.eu/eli/reg/2022/2554/oj | EUR-Lex title "Regulation - 2022/2554 - EN - DORA - EUR-Lex" | REAL-CITATION, obligation mapping |

Rule: for EU obligations, only EUR-Lex and official portals are
authoritative; summaries and press materials are never the basis
of a gate. Public-record sequencing milestones (illustrative,
not legal advice): DORA applies since 17 January 2025; the EU
AI Act general application has been in force since
2 August 2026. The next staged high-risk milestone is
2 December 2027 (Annex III / Article 6(2)); the following
is 2 August 2028 (Annex I / Article 6(1)). Specified
Article 5 amendments and the transition for covered pre-existing
synthetic-content systems fell on 2 December 2026.

<!-- BEGIN GENERATED EU AI ACT MILESTONE BLOCK -->
**Amended EU AI Act application-date matrix (source-controlled):**

| Date | Milestone | Legal provision | Scope and boundary |
| --- | --- | --- | --- |
| 2 August 2026 | AI Act general application date | Article 113, first paragraph | General application date; individual provisions have earlier or later application dates. |
| 2 December 2026 | Specified amended Article 5 provisions apply | Article 113(3)(a) | Article 5(1), first subparagraph, points (ba) and (bb), and Article 5(1a) and (1b). |
| 2 December 2026 | Transition for certain pre-existing synthetic-content systems | Article 111(4) | Providers of AI systems, including GPAI systems, generating synthetic audio, image, video, or text content and placed on the market before 2 August 2026 must take the necessary steps to comply with Article 50(2). |
| 2 December 2027 | Staged application for Annex III high-risk AI systems | Article 113(3)(c)(i) | Chapter III, Sections 1–3 (except Article 6(5)) for systems classified as high-risk under Article 6(2) and Annex III. |
| 2 August 2028 | Staged application for Annex I product-related high-risk AI systems | Article 113(3)(c)(ii) | Chapter III, Sections 1–3 (except Article 6(5)) for systems classified as high-risk under Article 6(1) and Annex I. |
| 2 August 2030 | Outer date for covered public-authority high-risk AI systems | Article 111(2) | Providers and deployers of high-risk AI systems intended for use by public authorities must take the necessary steps to comply by this date. |

**Interpretation control:** The general application date of 2 August 2026 is not the application date for every high-risk obligation. The Chapter III, Sections 1–3 dates are staged separately for Annex III / Article 6(2) systems and Annex I / Article 6(1) systems. Determine applicability from the system classification, operator role, sector rules, and transitional provisions; this matrix is not a legal opinion.

**Primary sources:**
- [Regulation (EU) 2026/1744 (Digital Omnibus on AI), Official Journal](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng)
- [Consolidated Regulation (EU) 2024/1689 (consolidated text dated 27 July 2026)](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:02024R1689-20260727)
<!-- Source checked: 2026-12-15 -->
<!-- END GENERATED EU AI ACT MILESTONE BLOCK -->

## 3. Repository gap analysis (state of main, 2026-12-06)

| # | Gap | Current state | Illustrative mapping | Priority |
| --- | --- | --- | --- | --- |
| 1 | Trust-gates workflow parse failure | open neutral PR #286 | EU AI Act Art. 15; DORA Ch. II | P0 |
| 2 | OPA bootstrapped by unpinned download | no pin, no checksum verify | DORA Ch. II; EU AI Act Art. 15 | P0, lever L-Q2027-Q1-01 (quorum) |
| 3 | Pre-window-close delivery merged (dossier-339, WP-144) | flagged, sole record | DORA Ch. III integrity; EU AI Act Art. 12 | P0 process |
| 4 | No dossier schema CI gate | manual verification only | EU AI Act Art. 12; DORA Ch. III | P1, open claim #330 |
| 5 | No e2e EGRC release gate | manual evidence checks | EU AI Act Art. 9, Art. 14 | P1 |
| 6 | Delivery-branch recycling blocked | fresh branch names; no delete tool | DORA Ch. II | P2 |
| 7 | Export paths lack watermark coverage | queued | EU AI Act Art. 12 | P2 |
| 8 | Crosswalk v1 mappings | crosswalk v2 queued | EU AI Act Art. 9; DORA Ch. II | P2 |

## 4. Concrete CI/CD gates (artifact, owner, status)

- G-01 Trust-gates parse gate: land the neutral quoting fix
  (#286), then assert the workflow parses on every push. Owner:
  release gate owner. Status: gated on #286 (open).
- G-02 Pinned OPA bootstrap: pin the OPA release, verify its
  published checksum before any policy evaluation, activate only
  via quorum ticket L-Q2027-Q1-01. Owner: compute governance
  escalation owner. Status: queued.
- G-03 Dossier schema gate: on every dossier PR validate the
  frozen root against ^0x[0-9a-f]{64}$, assert the seal timestamp
  is at or after the window close, and require provenance
  markers. Owner: verification turn operator. Status: queued
  (overlaps open claim #330).
- G-04 e2e EGRC gate: require a valid evidence contract for the
  release candidate before any tag. Owner: release gate owner.
  Status: queued, after G-01.
- G-05 Window-close gate: reject any artefact whose commit
  timestamp precedes its claimed window close; fabrications are
  flagged, never merged, never deleted. Owner: racing guard
  (runbook A-06). Status: process rule, automation queued.
- G-06 Lint gate: markdownlint and Deno checks remain neutral-
  only. Owner: CI trust loop. Status: active.

## 5. Owner-assigned rollout (one lever per quarter)

| Quarter | Lever | Gates | Owner | Milestone context |
| --- | --- | --- | --- | --- |
| Q4 2026 | unblock the trust gate | G-01, G-05 | release gate owner; racing guard | AI Act general application in force |
| Q1 2027 | pin the policy engine | G-02, G-03 | compute governance owner | Art. 6(1) milestone 2 Aug 2027 approaching |
| Q2 2027 | vkFMv4 quorum window | runbook B-03 | college, five of five | pre-milestone crypto posture |
| Q3 2027 | crosswalk v2 and audit dry run | knowledge backbone | knowledge cell | ahead of 2 Aug 2027 |
| Q4 2027 | watermark coverage and export gate | B-11, A-05 | release gate owner | post-milestone steady state |

Each quarter closes by transmitting a proof: the signed manifest
of the quarter-end window plus the quorum record for any
activated lever.

## 6. Constitutional architecture (CFE-1.0, Protocol SGR-028)
   [FICTIONAL]

Fictional posture from dossier-340: TLA+ revision 1201 with 73
of 73 invariants verified; Transcript Registry 477 entries;
Intervention Proof Verifier (IPV) smart contracts with 4,304
cumulative verifications; zk voting N-80 closed, N-81 open;
SGR-031 closed with target met 2026-11-17.

Recommendations for the 2026-2035 epoch:

1. Keep the one-invariant-per-edition cadence: every new control
  enters as a TLA+ invariant before it enters as a gate.
2. Freeze reference marks and amend them only by quorum, never
  by convenience.
3. Treat provisional records as permanent provenance: the
  dossier-339 pre-window-close filing stays in the chain,
  flagged; later windows chain over it, never around it.
4. Rehearse treaty audit readiness quarterly: re-verify one
  invariant, one zk voting round and one ledger window end to
  end.

Recommendations for the 2035-2100+ epoch:

1. Constitutional amendment protocol with zk-verifiable quorum:
  amendments are proposals that activate only on five-of-five
  college quorum with a transmitted proof.
2. Intergenerational ledger rollover: open a fresh Merkle chain
  at the epoch boundary anchored to the final 2035 root, so
  continuity survives storage-format change without rewriting
  history.
3. Succession rules for the supervisory automation cell: every
  fictional role in section 4 gets a named successor and a
  handover proof.
4. Registry horizon: Transcript Registry and IPV contracts get
  retention schedules with post-quantum signed archives per the
  addendum migration waves (OMNI-ADD-PQC-001).

## 7. Verification and change control

- Edition 2 is updated by the work package that changes a gate,
  a lever, or a cited milestone.
- One work package per PR; branches start fresh from main.
- Racing note 2026-12-06: open PRs #326 to #330 claim WP-146 to
  WP-150 and remain untouched; dossier-340 (WP-152) verified
  clean on all four channels; the 341 net is scheduled for
  2026-12-07T11:00:00Z.

*All gates, levers and identifiers attributed to GIEN or
Omni-Sentinel in this plan are fictional simulated data from the
governance-simulation universe, provided as placeholders. The
EU AI Act and DORA citations are real and were validated against
EUR-Lex on 2026-12-06; mappings are illustrative, are not legal
advice, and imply no compliance or endorsement.*
