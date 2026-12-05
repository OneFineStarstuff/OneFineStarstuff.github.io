# Omni-Sentinel Remediation Playbooks

| Field | Value |
| --- | --- |
| Document ID | OMNI-DRB-REM-001 |
| Work package | WP-148 |
| Edition | 1.0, 2026-12-07 |
| Status | OPERATIONAL PLAYBOOKS, CLASS_1, PUBLIC-SIM |
| Register of record | OMNI-REG-MON-001 (WP-137) |
| Runbook of record | OMNI-DRB-MON-001 (WP-145) |
| Suite design | OMNI-DOC-SUITE-001 (WP-141) |
| Owner | GIEN Supervisory Automation Cell (fictional) |

> Fictional simulation notice. GIEN, Omni-Sentinel, Sentinel v2.4,
> CFE-1.0, Protocol SGR-028, the GIEN treaties, and every index,
> threshold, metric and identifier in these playbooks are fictional
> simulated constructs with placeholder values. Real regulations and
> standards (NIST FIPS 203/204/205, Regulation (EU) 2024/1689,
> Regulation (EU) 2022/2554, NIST AI RMF, ISO/IEC 42001 and the
> others named in the register) are cited for context only. No
> endorsement, no legal advice, and no claim of compliance is made
> or implied.

## 1. Purpose and scope

This pack is the remediation companion to the monitoring and
alerting runbook (OMNI-DRB-MON-001, WP-145) and resolves the
suite guide follow-up Q7 R2: step-by-step remediation playbooks
per loop. The register defines what is monitored and the ladder;
the runbook defines detect-through-escalate; these playbooks
define the concrete repair sequences a responder executes once
the runbook hands off to remediation.

One playbook per loop, keyed to the runbook identifiers
(A-01 through A-07 for the real repository and delivery loops,
B-01 through B-11 for the simulated supervision loops). The
trigger conditions are quoted from the runbook and are not
redefined here; where a step needs a threshold, it refers to the
runbook rather than restating a value.

## 2. How to use these playbooks

1. Enter at the loop named by the alert; do not improvise a new
   sequence while a playbook exists.
2. Every remediation captures evidence as it runs: command or
   action, timestamp in UTC, actor, and result. Evidence lands
   in the dossier section for the loop and in the transmission
   manifest of the window that closes at 09:00 UTC.
3. Never weaken a gate to restore green, never fabricate an
   unobserved window (a dossier may only be produced after its
   window closes at 09:00 UTC), and never alter quoted
   regulatory or attestation text.
4. De-escalation follows the runbook verification clauses; a
   playbook may add verification steps but never removes one.
5. Each playbook ends with an expected-behavior note describing
   what changes once the planned governance, compliance, and
   observability updates land (schema-in-CI dossier validation,
   per-loop automation, PQC addendum adoption).

## 3. Class A remediation playbooks (real loops)

### A-01 Daily supervisory dossier dispatcher remediation

Preconditions: access to the delivery branch list, the
dispatcher task configuration, and the window calendar.

1. Confirm the miss: check main for
   GIEN_Daily_Dossier_YYYY-MM-DD.md and the sealed root block;
   check open PRs from delivery branches.
2. Verify the delivery timestamp is at or after the window close
   (09:00 UTC). A pre-close delivery is a fabricated window:
   flag it per A-06 and do not accept it silently.
3. Wait for the safety-net turn at 11:00 UTC; do not repair
   before it fires.
4. After the net fires, inventory the delivery legs (repository
   PR, Drive export, Notion summary) and repair only the legs
   that are missing or failed verification.
5. If the dispatcher task itself failed, recreate it with a
   self-contained prompt (latest sealed baselines, duplicate
   guard, string-form Notion title rule, parent-page
   disambiguation, permanent 0-byte file list, next-net duty).
6. Record the repair in the next dossier delivery note.

Evidence: leg inventory, timestamps, repair commands, and the
final verification of each restored leg.

Expected behavior after updates land: schema-in-CI validation of
the produced dossier catches format defects before delivery, so
the manual leg inventory shrinks to the transmission legs only.

### A-02 Dossier safety-net chain remediation

Preconditions: access to the scheduled task list and its create,
update, and pause operations.

1. List scheduled tasks; confirm exactly one scheduled net for
   tomorrow 11:00 UTC plus the recurring dispatcher.
2. If the next net is missing, create it directly with the
   self-contained prompt bundle from A-01 step 5.
3. If create hits the active limit of 5, repurpose the oldest
   fulfilled one-time net slot via update. Do not rely on
   revival: a completed one-time task is terminal.
4. Never touch paused dispatcher 4c6448ae or the paused legacy
   nets 9bb5bf3c and ff283ca7.
5. Re-count active tasks and confirm the chain links to
   tomorrow's net.

Evidence: before and after task lists with identifiers.

Expected behavior after updates land: a chain-integrity check in
the verification turn alerts on a missing next-net link before
the fire window, turning this repair from discovery at fire time
into a same-day fix.

### A-03 CI trust gates and PR quality remediation

Preconditions: workflow logs for the failing run, write access
to fix branches.

1. Classify the failure: workflow parse failure versus check
   failure.
2. Parse failure on a PR head: check whether the head carries
   the step-name quoting fix owned by neutral PR #286; if not,
   note the dependency and leave the EGRC e2e wiring gated.
3. Parse failure on main: this is L2 for CI. Reproduce the YAML
   parse locally, ship the quoting or structure fix as its own
   PR, and verify the workflow parses before merge.
4. Check failure on a PR: read the failing job log, reproduce
   locally when feasible, and ship the fix as a separate PR.
   Check failures block merge; do not bypass.
5. Lint-only repairs stay neutral and are never auto-merged.

Evidence: failing job link, root cause line, fix PR link, and
the green re-run.

Expected behavior after updates land: the trust-gates workflow
parses on all branches once #286-class fixes land, and the
dossier schema validation runs as a CI step so format defects
surface at PR time rather than at delivery.

### A-04 Pre-commit and policy-engine remediation

Preconditions: local pre-commit installed, OPA bootstrap
checksum recorded.

1. Re-run the failing hook with checksum verification enabled;
   a checksum mismatch means the downloaded binary is not the
   recorded one and must not be used.
2. A failing hook blocks the commit; fix the finding. Do not
   bypass the hook.
3. Repeated OPA bootstrap download failures: record each
   occurrence in the OPA pin-fill quorum ticket (lever
   L-Q2027-Q1-01) and continue with the pinned toolchain.

Evidence: hook output, checksum result, and ticket updates.

Expected behavior after updates land: the OPA pin is filled by
quorum and the bootstrap download leaves the critical path.

### A-05 Deployment health remediation

Preconditions: Vercel and Netlify project access, build logs.

1. Classify: build failure versus configuration failure.
2. The deploy-netlify failure class is owned by neutral PR
   #166; diagnose there and never work around silently.
3. Build failure: reproduce the build locally, fix, and let the
   preview re-run on the fix PR.
4. After the watermark coverage work package lands, an export
   path without watermark coverage fails the preview by design;
   treat that failure as the control working, and remediate the
   export path, not the gate.
5. Production deploy failure on main is L2: freeze further
   merges until the deploy is green or rolled back.

Evidence: build log excerpt, root cause, fix PR, green deploy.

Expected behavior after updates land: watermark coverage is
complete across export paths, removing that failure class.

### A-06 Branch hygiene and racing duplicate remediation

Preconditions: PR list access, the 64-hex rule, and the window
calendar.

1. Do not merge a racing or suspicious delivery.
2. Validate the claim: Merkle root must be 0x-prefixed and
   exactly 64 lowercase hex characters; any other length is a
   defect, not a variant. The commit timestamp must be at or
   after the window close.
3. Compare against the known racing signatures; as of the
   2026-12-05 note: PR #308 (fabricated dossier-338, 96-hex
   root), PR #309 (duplicate register), PR #315 (claims WP-138),
   PR #316 (claims WP-140).
4. When the canonical branch name is occupied by a stale claim,
   ship the work package from a fresh branch name and note the
   abandoned branch in the record.
5. Flag fabricated deliveries for manual close. They are never
   re-delivered and never silently deleted.
6. A fabricated delivery merged to main is L3 for the
   record-integrity lane: call it out in the next dossier and
   the Knowledge bullet, and require a signed re-seal of the
   affected window.

Evidence: claim validation results, branch notes, and the
dossier callout.

Expected behavior after updates land: dispatcher-run racing
guards keep catching duplicate claims before merge, and the
schema-in-CI step rejects malformed dossier records at PR time.

### A-07 Knowledge baseline remediation

Preconditions: edit access to the knowledge baseline document.

1. Add the missing bullet for the merged PR using a
   unique-anchor edit that re-includes the anchor text.
2. Grep-verify the anchor landed exactly once.
3. If the anchor collides, extend the anchor with the date
   before re-adding.

Evidence: the diff and the grep verification count.

Expected behavior after updates land: unchanged; this loop is
already minimal.

## 4. Class B remediation playbooks (simulated loops)

### B-01 Systemic-risk index remediation

Preconditions: window aggregation job access, index threshold
bands, college vote registry.

1. Re-run the window aggregation for the affected indices; the
   GIEN indices are fictional and all values are placeholders.
2. Confirm the evidence quote age at seal was within the 12 h
   bound; a stale quote re-routes to B-11.
3. At L2 (two consecutive worsening windows): hold the affected
   college votes and notify the compute governance owner.
4. At L3 (kernel-floor loss or p(doom)_kernel above its
   threshold): fail closed the window seal, page supervisory
   on-call, and freeze the affected release gate until two
   clean windows verify.
5. De-escalate only after two clean windows.

Evidence: aggregation re-run output, vote-hold records, seal
state.

Expected behavior after updates land: the index poller holds the
vote registry itself, so step 3 becomes an automated hold with a
manual release rather than a manual hold.

### B-02 Attestation coherence remediation

Preconditions: node quarantine capability, re-attestation
tooling.

1. Quarantine the failed node; it leaves the coherence count
   until it re-attests.
2. Collect the failed PCR_MATCH quote and compare it against
   the measured boot chain of record; a mismatched chain is a
   rebuild, not a re-attest.
3. Re-attest the node; on success, recount density across the
   52 enclaves.
4. A transient below the 99.6 percent density bound is L1:
   record it and watch the follow-up window.
5. Verification: 52 of 52 enclaves restored at the 99.7 percent
   level with zero transients in the follow-up window.

Evidence: failed quote, rebuild or re-attest record, density
recount.

Expected behavior after updates land: quarantine and re-attest
run automatically on PCR_MATCH failure, with the responder
handling only chain mismatches.

### B-03 WORM ledger and Object Lock remediation

Preconditions: ledger head snapshot tooling, college quorum
channel, key-integrity analysis under CFE-1.0 [FICTIONAL].

1. Freeze the seal and halt dossier transmission immediately;
   this playbook overrides delivery timelines.
2. Snapshot the ledger head; compare the chained root against
   the prior window root and record the first divergent block.
3. Verify every signature block against FIPS 204 (ML-DSA) and
   FIPS 205 (SLH-DSA) verification semantics; a Falcon-1024
   block is a fictional platform choice and verifies against
   the platform key of record.
4. Confirm the S3 Object Lock state: compliance mode, retention
   window, and no state changes in the window.
5. Open the key-integrity analysis; page supervisory on-call.
6. Recovery requires a signed re-seal from the verified head
   with college quorum. The vkFMv4 rotation (lever
   L-Q2027-Q2-01, PROPOSED, inert) stays locked until five of
   five college quorum.
7. Verification: chained root continuity restored across the
   next two seals.

Evidence: divergent-block report, signature verification log,
Object Lock state export, quorum record.

Expected behavior after updates land: hourly verification runs
the signature and Object Lock checks itself and pages with the
divergent block pre-identified.

### B-04 zkML pipeline remediation

Preconditions: proof-pipeline stage access, prover queue
tooling, fairness monitor.

1. Hold the affected college votes.
2. Identify the failing stage (witness generation, proving,
   aggregation, or verification) from the pipeline metrics.
3. Roll back the failing stage to its last known-good build;
   do not hot-patch a proving system during an incident.
4. Drain and replay the prover queue from the rollback point.
5. Check the fairness monitor: the Disparate Impact Ratio floor
   is 0.92 for verification in this loop.
6. Liveness probe loss is L2: if the probe does not return
   after the rollback replay, fail closed the affected college
   votes for the window.
7. Verification: proof success back at 99.5 percent or better,
   p99 at or below 3.4 s, and the DI floor met for one window.

Evidence: stage metrics, rollback record, replay counts, DI
value.

Expected behavior after updates land: stage metrics trigger
rollback automatically; the responder verifies and releases.

### B-05 Digital Twin replay remediation

Preconditions: replay manifest access, release gate freeze
capability.

1. Freeze the affected release gate; a non-identical replay is
   L3.
2. Capture the replay diff: panel, step, expected versus
   observed, and the manifest digest pair.
3. Re-run the affected panel series in isolation to separate a
   panel defect from a manifest defect.
4. Manifest defect: re-issue the manifest and require a fresh
   bit-identical replay. Panel defect: file the panel fix as
   its own work package; the gate stays frozen until the fixed
   panel replays bit-identically.
5. Verification: bit-identical replay restored for one full
   window.

Evidence: replay diff, isolated re-run results, gate state.

Expected behavior after updates land: diff capture is automated
and attached to the alert; the responder starts at step 3.

### B-06 ASA drift and containment remediation

Preconditions: containment invocation, VoiceCommander
[FICTIONAL] emergency-stop drill kit with the arm/confirm
two-step flow.

1. Invoke containment on the affected supervisory agent.
2. Capture the drift measurement and the containment invocation
   timestamp.
3. Run the VoiceCommander emergency-stop drill: arm, confirm,
   measure. Record the kill-switch median against the 2.0 s
   L2 bound and the 1.6 s target.
4. If drift beyond 0.1 sigma and a kill-switch median above
   2.0 s occur together, this is L3: fail closed and page
   supervisory on-call.
5. Verification: drift back inside 0.1 sigma and kill-switch
   median at or below 1.6 s for one window.

Evidence: drift measurement, containment record, drill timings.

Expected behavior after updates land: the drill kit reports the
median and bound comparison directly, removing manual timing
capture.

### B-07 OSCAL and OPA drift remediation

Preconditions: policy merge block capability, quorum ticket
tracker, SSP and assessment-results validators.

1. Block the policy merge that produced the drift.
2. Open the quorum ticket describing the Δ_OSCAL change and the
   Rego pass ratio delta against the 72 of 72 bound.
3. Revalidate the OSCAL SSP and assessment results against the
   catalog of record; record any control statements that moved.
4. Re-run the OPA/Rego suite to a full pass before unblocking.
5. Verification: Δ_OSCAL 0 at the next seal with the quorum
   record on file.

Evidence: quorum ticket, SSP revalidation output, Rego run log.

Expected behavior after updates land: the crosswalk job produces
the diff and opens the quorum ticket itself.

### B-08 ZTAI-02 remediation

Preconditions: zk voting round tooling, control gate registry.

1. Confirm the finding and its SLA clock; an open finding past
   SLA is L2.
2. Hold the affected control gate.
3. Open the next zk voting round for the remediation evidence;
   a failed zk vote on the affected control is L3 for that
   control.
4. On round closure at 99.6 percent or better, release the
   control gate and close the finding.
5. Verification: the round closes at or above the threshold
   with the finding closed.

Evidence: finding record, round transcript, gate release.

Expected behavior after updates land: SLA clocks alert before
breach, converting breaches into warnings.

### B-09 GitOps posture remediation

Preconditions: reconciliation alert configuration, change-source
audit access.

1. Let the auto-reverter restore declared state; do not
   hand-reconcile.
2. Audit the change source that caused the drift; repeated
   drift inside one window is L2.
3. Tighten reconciliation alerts for the offending path and
   record the source in the dossier.
4. Verification: 219 of 219 declared for one window.

Evidence: drift events, audit note, alert change.

Expected behavior after updates land: unchanged in sequence;
alert tightening becomes data-driven from the drift source
registry.

### B-10 Omega-GAR escalation remediation

Preconditions: escalation annex, A1 and A2 audience channels.

1. Enter the escalation annex at the current EL level; EL-2 or
   worse is L2 and up.
2. Notify A1 and A2 audiences with the mapped obligation
   references from the traceability matrix; real frameworks are
   cited verbatim and the mapping is illustrative only.
3. Hold any L2 escalations that require college votes until the
   annex flow completes.
4. Verification: EL-1 for one window before stand-down.

Evidence: annex flow record, notification receipts.

Expected behavior after updates land: the annex flow is
checklist-driven in the alert payload itself.

### B-11 Evidence freshness remediation

Preconditions: re-seal capability, evidence archive access.

1. Identify the stale evidence: quote age above 12 h at seal is
   L2.
2. Refresh the evidence from its source of record; do not
   backdate a quote.
3. Re-seal the window with fresh evidence and record the stale
   span in the dossier.
4. Verification: quote age 12 h at the next seal.

Evidence: stale span record, refreshed quote, re-seal root.

Expected behavior after updates land: freshness is checked at
aggregation time, so stale quotes are caught before the seal
step.

## 5. Cross-loop interactions

- B-03 (ledger freeze) overrides A-01 delivery: while the seal
  is frozen, no dossier is transmitted, and the A-01 repair
  waits for the signed re-seal.
- B-05 (replay failure) freezes a release gate, which surfaces
  in A-03 as a red gate; the A-03 responder must not fix the
  gate, only reference the B-05 record.
- B-11 (stale evidence) feeds B-01: a stale quote discovered in
  the index re-run re-routes to the freshness playbook.
- A-06 (racing guard) verdicts feed B-10: a fabricated delivery
  merged to main raises the escalation lane to L3.

## 6. Change control

- These playbooks are updated by the same work package that
  changes a loop, a threshold, or a response step, together
  with the register and the runbook.
- One work package per PR; branches start fresh from main.
- Threshold values are never restated as new numbers here; the
  runbook and register remain the sources of record.

*All telemetry, indices, thresholds and identifiers in these
playbooks that describe GIEN or Omni-Sentinel are fictional
simulated data from the governance-simulation universe, provided
as placeholders. Real standards and regulations are cited for
context only, with no implication of compliance or endorsement.*
