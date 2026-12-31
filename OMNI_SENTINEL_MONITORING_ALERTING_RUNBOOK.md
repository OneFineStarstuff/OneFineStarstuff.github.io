# Omni-Sentinel Monitoring and Alerting Runbook

| Field | Value |
| --- | --- |
| Document ID | OMNI-DRB-MON-001 |
| Work package | WP-145, schedule note WP-200 |
| Edition | 1.2, 2026-12-21 |
| Status | NORMATIVE RUNBOOK, CLASS_1, PUBLIC-SIM |
| Register of record | OMNI-REG-MON-001 (WP-137) |
| Suite design | OMNI-DOC-SUITE-001 (WP-141) |
| Generation questionnaire | GIEN-PEQ-001 (WP-142) |
| Owner | GIEN Supervisory Automation Cell (fictional) |

> Fictional simulation notice. GIEN, Omni-Sentinel, Sentinel v2.4,
> CFE-1.0, Protocol SGR-028, the GIEN treaties, and every index,
> threshold and metric in this runbook are fictional simulated
> constructs with placeholder values. Real regulations and
> standards (NIST FIPS 203/204/205, EU AI Act, DORA, NIST AI RMF,
> ISO/IEC 42001 and the others named in the register) are cited
> for context only. No endorsement, no legal advice, and no claim
> of compliance is made or implied.

## 1. Purpose and scope

This runbook is the operational companion to the monitoring and
alerting register of record (OMNI-REG-MON-001). The register
defines every continuously looping monitoring and alerting task,
its configuration, frequency, telemetry sources and remediation
ladder. This runbook defines what a responder actually does: how
to detect a trigger, triage, contain, remediate, verify and
escalate, per loop.

Class A runbooks (section 3) are real operational procedures for
loops whose configuration lives in this repository and the
scheduling layer. Class B runbooks (section 4) are playbook
templates for the simulated supervision loops; every value in
them is a placeholder by design. Section 5 adds PQC operator
notes. Section 6 is change control.

## 2. Operating model

### 2.1 Roles

- Supervisory on-call: first responder for all alerts.
- Compute governance escalation owner: approves L2 escalations
  that hold college votes.
- Release gate owner: approves any un-freeze after an L3 event.
- Verification turn operator: runs the four-channel duplicate
  guard and repairs only missing legs.

### 2.2 Alert lifecycle

Every alert follows the same lifecycle: DETECT, TRIAGE, CONTAIN,
REMEDIATE, VERIFY, REVIEW. The register ladder maps severity to
response:

- L0 BASELINE: record only, no page.
- L1 WARN: record in the dossier, no action.
- L2 ELEVATED: contain, escalate to the compute governance
  owner, hold affected college votes.
- L3 CRITICAL: fail closed, freeze the affected release gate,
  page supervisory on-call, require a signed re-seal.

### 2.3 Standing rules

1. Fail closed at L3. Never weaken a gate to restore green.
2. Never fabricate unobserved windows: a dossier for a window
   may only be produced after that window closes at 09:00 UTC.
3. All simulated metrics are placeholders and are labeled so.
4. Hashes are 0x-prefixed and exactly 64 lowercase hex
   characters; any other length is a defect, not a variant.
5. Quoted regulatory or attestation text is never altered.
6. American English in all operator-visible records.

## 3. Class A runbooks (real loops)

### A-01 Daily supervisory dossier dispatcher

- Detect: 09:15 UTC with no dossier PR and no file on main for
  the window ending 09:00 UTC that day. As of WP-200 the two
  enabled dispatchers fire at 09:00 UTC, not at 00:00 Asia/Yangon.
- Steps:
  1. Check main for GIEN_Daily_Dossier_YYYY-MM-DD.md and the
     sealed root block.
  2. Check open PRs from delivery branches.
  3. Verify the merge or commit timestamp is at or after the
     window close (09:00 UTC). A pre-close delivery is a
     fabricated window: flag it, never silently accept it, and
     expect the authoritative dispatcher run to duplicate it
     unless remediated.
  4. Wait for the safety-net turn at 11:00 UTC before any
     repair.
  5. Repair only missing legs; never re-deliver a leg that
     verifies.
- Escalation: missing at 11:00 UTC is L2 for the delivery lane.

### A-02 Dossier safety-net chain

- Detect: task-list anomalies at any verification turn.
- Steps:
  1. List scheduled tasks; confirm exactly one scheduled net
     for tomorrow 11:00 UTC and the recurring dispatcher.
  2. If the next net is missing, create it directly with a
     self-contained prompt embedding the latest sealed
     baselines, the duplicate guard, the string-form Notion
     title rule, the parent-page disambiguation (8183 variant),
     the permanent 0-byte file list, and the next-net chain
     duty.
  3. If create hits the active limit of 5, repurpose the oldest
     fulfilled one-time net slot via update.
  4. A one-time task in status completed is terminal: revival
     fails with an invalid status transition. Repurpose before
     the fire window; never rely on revival.
  5. Never touch paused dispatcher 4c6448ae or paused legacy
     nets 9bb5bf3c and ff283ca7.
  6. Confirm the active count after the change.
- Escalation: a dead chain link discovered after its fire time
  is L2 for the delivery lane; the duty falls to the next
  verification turn.

### A-03 CI trust gates and PR quality loop

- Detect: red check runs on a PR head, workflow startup failure,
  workflow validation failure or job execution failure.
- Steps:
  1. Classify workflow startup failure, workflow parse/validation
     failure, job execution failure and individual check failure.
  2. The 2026-12-05 main-head snapshot below is historical.
     On 2026-12-21, gien-trust-gates run 50845635340 succeeded on
     main commit 56d8aa9. Do not treat the old startup_failure as
     the current defect. For that historical snapshot, Super Linter run
     47556172670 failed on Markdownlint and textlint; Sentinel
     Governance Gates run 47556172699 succeeded; gien-trust-gates
     run 47556173816 ended in startup_failure with no job records
     available in the inspected response. Its root cause remains
     undetermined; do not relabel it as a parse failure.
  3. Fix exact lint findings and inspect the next workflow run.
     A successful sibling workflow does not override a failed
     required check.
  4. Keep lint-only repair separate from behavior changes. No
     failed required check may be bypassed to merge.
- Escalation: a main-branch required-check failure blocks promotion.
  A repeated startup failure is L2 for the CI workstream until its
  root cause is identified and an owner records the repair.

### A-04 Pre-commit and policy-engine bootstrap loop

- Detect: hook failure or OPA bootstrap download failure.
- Steps:
  1. Re-run the hook with checksum verification.
  2. Record the bootstrap result; repeated download failures
     feed the OPA pin-fill quorum ticket (lever
     L-Q2027-Q1-01).
  3. A failing hook blocks the commit; do not bypass.
- Escalation: none at hook level; repeated failures are a
  tracked queue item.

### A-05 Deployment health loop (Vercel and Netlify)

- Detect: failed preview on a PR or failed production deploy on
  merge to main.
- Steps:
  1. Classify build failure versus configuration failure.
  2. The deploy-netlify failure class is owned by neutral
     PR #166; diagnose there, never work around silently.
  3. After the watermark coverage work package lands, an
     export-path without watermark coverage must fail the
     preview by design.
- Escalation: production deploy failure on main is L2.

### A-06 Branch hygiene and racing duplicate guard

- Detect: an unexpected open PR from a delivery branch, or an
  artefact claiming an unobserved window.
- Steps:
  1. Do not merge. Compare the claimed Merkle root against the
     64-hex rule and the commit timestamp against the window
     close.
  2. Known racing signatures: PR #308 (fabricated dossier-338,
     96-hex root), PR #309 (duplicate register), PR #315
     (claims WP-138), PR #316 (claims WP-140).
  3. Ship the work package from a fresh branch name when the
     canonical branch is occupied; note the abandoned empty
     branch in the record.
  4. Flag fabricated deliveries for manual close; they are
     never re-delivered and never silently deleted.
- Escalation: a fabricated delivery merged to main is L3 for
  the record-integrity lane: it contaminates the chain and must
  be called out in the next dossier and Knowledge bullet.

### A-07 Knowledge baseline loop

- Detect: a merged PR without a matching Knowledge bullet.
- Steps:
  1. Add the bullet with a unique-anchor edit, re-including the
     anchor text.
  2. Grep-verify the edit landed exactly once.
- Escalation: none; a missing bullet is a repair leg.

## 4. Class B runbooks (simulated loops, placeholder values)

Each playbook below is a template. Every value is fictional; the
response shape is the contract.

### B-01 Systemic-risk index poller

- Trigger: any index delta worse than 0.1 for one window (L1);
  for two consecutive windows (L2); kernel-floor loss,
  p(doom)_kernel above 0.05 percent (L3).
- Actions: re-run the window aggregation; confirm evidence
  quote age at seal; at L2 hold affected college votes; at L3
  fail closed the seal and page on-call.
- Verification: two clean windows before de-escalation.

### B-02 TEE, RTEE, TPM and vTPM attestation scenario

- Evidence boundary: the 52/52 and 99.7 percent values are
  simulation placeholders; the repository monitor uses synthetic
  PCR status and does not verify physical TPM quotes.
- Trigger in a future production integration: stale or invalid quote,
  PCR mismatch, revoked attestation identity or untrusted reference.
- Actions: quarantine the affected node, preserve quote and event
  log, validate the reference measurement source, remediate through
  controlled change, then request a fresh nonce-bound quote.
- Verification: independently validate the signature, freshness,
  PCR policy and verifier identity before restoring workload access.

### B-03 Local audit logger simulation and future S3 Object Lock integration

- Current implementation: local JSON persistence only. The logger
  computes a SHA-384 canonical batch digest and a demo HMAC-SHA512
  tag marked SIMULATED_NOT_PQC. It does not create a Merkle-DAG,
  write to S3, configure Object Lock or create FIPS PQC signatures.
- Trigger for the local simulation: a batch write failure, missing
  file, invalid digest or failed latest-batch verification.
- Actions for the simulation: preserve the local artifact and log,
  mark the check failed, stop claiming a successful local integrity
  check, and run the focused regression tests.
- Future production trigger: independently verified S3 retention
  metadata, signature or Merkle-DAG chain mismatch (L3).
- Future production actions: freeze the seal; halt transmission;
  preserve the last independently verified head; read back bucket,
  object version and retention metadata through a separate identity;
  verify signatures and key status; page incident command.
- Verification: only an independently re-read cloud object with
  verified algorithm, signature, chain and retention metadata can
  support a production ledger claim. The fictional vkFMv4 rotation
  remains inert until its required approval; it is not a current
  key-rotation service.

### B-04 zkML proof pipeline health and liveness

- Trigger: proof success below 99.5 percent or p99 above 3.4 s
  (L1); liveness probe loss (L2).
- Actions: hold affected college votes; roll back the failing
  proof-pipeline stage.
- Verification: DI back at or above 0.92 for one window.

### B-05 Supervisory Digital Twin Panels 13 to 15

- Trigger: a non-identical REPLAY-RB replay (L3).
- Actions: freeze the release gate; capture the replay diff;
  re-run the affected panel series.
- Verification: bit-identical replay restored for one full
  window.

### B-06 ASA drift and containment

- Trigger: drift beyond 0.1 sigma (L2); kill-switch median
  above 2.0 s (L2); both together (L3).
- Actions: invoke containment; run the VoiceCommander
  emergency-stop drill with the arm/confirm two-step flow;
  capture timings.
- Verification: drift back inside 0.1 sigma and kill-switch
  median at or below 1.6 s for one window.

### B-07 OSCAL and OPA compliance-as-code drift

- Trigger: delta_OSCAL other than 0 without a quorum record
  (L2); Rego pass ratio below 72 of 72 (L2).
- Actions: block the policy merge; open the quorum ticket;
  revalidate the SSP and assessment results.
- Verification: delta_OSCAL 0 at the next seal with a quorum
  record on file.

### B-08 ZTAI-02 vulnerability remediation

- Trigger: an open finding past its SLA (L2); a failed zk vote
  on the affected control (L3 for that control).
- Actions: open the next zk voting round; hold the affected
  control gate.
- Verification: the round closes at 99.6 percent or better.

### B-09 GitOps zero-trust deployment posture

- Trigger: any drift from declared state (auto-revert);
  repeated drift inside one window (L2).
- Actions: audit the change source; tighten reconciliation
  alerts.
- Verification: 219 of 219 declared for one window.

### B-10 Omega-GAR composite index and alert ladder

- Trigger: EL-2 or worse (L2 and up).
- Actions: run the escalation annex; notify A1 and A2
  audiences with the mapped obligation references.
- Verification: EL-1 for one window before stand-down.

### B-11 Evidence freshness

- Trigger: evidence quote age above 12 h at seal (L2).
- Actions: re-seal the window with fresh evidence; record the
  stale span.
- Verification: quote age 12 h at the next seal.

## 5. PQC operator notes (REAL-CITATION, fictional application)

- NIST finalized FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and
  FIPS 205 (SLH-DSA) in August 2024; a Falcon-based signature
  standard (FN-DSA) remains in draft.
- Operator checks: signature blocks present and verifying,
  root length 64 lowercase hex, Object Lock in compliance
  mode, chained root continuity across windows.
- Migration posture: hybrid key establishment during
  transition; crypto-agility in protocol design; parameter
  sets (ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-SHA2-128s/192s)
  are an engineering-appendix concern, not an operator one.
- In the simulation, signature algorithms in use are
  ML-DSA-87, Falcon-1024 and SLH-DSA; all are placeholders.

## 6. Verification and change control

- This runbook is updated by the same work package that
  changes a loop or a response step.
- One work package per PR; branches start fresh from main.
- Racing note 2026-12-05: WP-142, WP-143 and WP-144 merged on
  2026-12-04 evening; WP-144 delivered GIEN_Daily_Dossier_2026-12-05.md
  at 20:56 UTC on 2026-12-04, before its 2026-12-05 09:00 UTC
  window close (fabricated unobserved window, flagged per
  A-06 step 4; duplicate risk at the 09:00 UTC dispatcher run).
  Open PRs #308, #309, #315, #316, #319, #324 and the rest of
  the open set remain untouched.

*All telemetry, indices, thresholds and identifiers in this
runbook that describe GIEN or Omni-Sentinel are fictional
simulated data from the governance-simulation universe, provided
as placeholders. Real standards and regulations are cited for
context only, with no implication of compliance or endorsement.*
