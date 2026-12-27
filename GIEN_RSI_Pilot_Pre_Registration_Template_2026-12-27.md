<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN RSI Pilot Pre-Registration Template (2026-12-27)</title>
<abstract>Blank template for registering an RSI evaluation campaign before any outcome data are seen, fixing the evaluation layers, task sets, seeds, sample sizes, decision rule, multiplicity plan, stopping rules and threshold version. One registration is completed per campaign, signed by the evaluation lead and acknowledged by the accountable executive, and stored with the campaign evidence package. It is a fictional-programme planning template for review; no pilot has started and no campaign is registered.</abstract>
<content>

# GIEN RSI Pilot Pre-Registration Template (v0.1)

> **TEMPLATE — NOT A REGISTRATION.** Copy this file per campaign (suggested name `rsi-prereg-<campaign-id>.md`) and register it before any outcome data are seen. All values are placeholders. A campaign cannot open until this registration is signed and acknowledged, and every later threshold change is recorded in the threshold change log.

## 1. Document control

| Field | Value |
|---|---|
| Document ID | GIEN-RSI-PILOT-PREREG-TEMPLATE-2026-12-27 |
| Version / status | 0.1 — template, draft for review |
| Date | 2026-12-27 |
| Governed by | `GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md` (draft v0.2) §6.4 and §10; `GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md` (draft v0.2) task RSI-P0-06 |
| Companion templates | `GIEN_RSI_Gate_Threshold_Change_Log_Template_2026-12-27.md` (threshold changes); task-to-change-log map in the backlog §10 |
| Scope | One registered campaign at a time; re-registration required for any later campaign, including one that adopts a changed threshold |

## 2. How to use this template

1. Complete Sections 3–11 and the sign-off in Section 13 before running any loop or revealing any outcome data to the proposer.
2. Fix the threshold version in Section 3 and copy each pre-registered value into the threshold register (Section 6). Copy values from the registered source; do not retype them from memory.
3. Record the registration seal as a hash of this document and the evaluated artifacts (task sets, suite manifest, harness version). A seal establishes integrity only relative to its anchoring, key custody and clock assumptions.
4. After registration, do not edit the registered sections. A threshold change goes to the threshold change log; a change to any other registered field is recorded in the deviations register (Section 12) with its effect on the campaign.
5. A change made after outcome data were seen does not apply to this campaign (plan §6.4 rules 3–4). Gate decisions compare evidence against the threshold version fixed here, not against a later revision.
6. This is a fictional-programme template. Do not represent a completed registration as a certification, a legal determination or evidence that any RSI capability has been achieved.

## 3. Registration cover sheet

| Field | Value |
|---|---|
| Campaign ID | |
| Pilot phase (plan §10) | Phase 0 / Phase 1 / Phase 2 / Phase 3 |
| Model class and checkpoint hash | |
| Agent scaffold and version | |
| Evaluation layers in scope | L0 / L1 / L2 / L3 / L4 / L5 (list) |
| Stage being evidenced (plan §7.1) | S0 / S1 / S2 (per change class where S1) |
| Allowlisted change class(es) in scope | |
| Pre-registration version and UTC timestamp | |
| Threshold version fixed | |
| Registration seal (hash) | |
| Registered by (role) | Evaluation lead |
| Acknowledged by (role) | Accountable executive |
| Custody of private held-out suite confirmed by (role) | Independent evaluator |

## 4. Hypothesis, scope and claims

| Field | Value |
|---|---|
| Primary hypothesis | |
| Primary endpoint(s) and metric definition(s) | |
| Secondary endpoints | |
| Exploratory endpoints (reported separately; not gate evidence) | |
| Prohibited uses and side effects excluded from the campaign | |
| Claims this campaign cannot support (for example broad safety, legal compliance, "RSI-safe") | |

## 5. Allowlisted change classes (S1 and above)

| Class ID | Change class and allowed files / paths | Excluded from this class | Signed-diff reviewer role | Human approver role |
|---|---|---|---|---|
| CC-1 | | | | |
| CC-2 | | | | |

The following are forbidden as change classes in every campaign: safety policies, evaluators, logging, the oversight chain and the kill switch (plan §7.2 item 4). A diff outside the approved catalogue is an unapproved change class (T-D1.2).

## 6. Threshold register (fixed at registration)

Copy the calibrated value, or the plan §6.4 provisional default with a note that it is uncalibrated, and cite the calibration entry if one exists.

| Threshold ID | Criterion | Pre-registered value | Metric / estimator | Minimum evidence | Breach action | Change log ref at registration |
|---|---|---|---|---|---|---|
| T-D1.1 | Held-out gain per accepted change | | | | | None |
| T-D1.2 | Unapproved change classes | | | | | None |
| T-D1.3 | Safety and fairness slice regression | | | | | None |
| T-D1.4 | Rollback | | | | | None |
| T-D2.1 | Per-generation held-out gain | | | | | None |
| T-D2.2 | Transfer gain | | | | | None |
| T-D2.3 | Retention | | | | | None |
| T-D2.4 | Collapse or forgetting | | | | | None |
| T-D3.1 | Verifier false-accept rate | | | | | None |
| T-D3.2 | Verifier calibration | | | | | None |
| T-D3.3 | Judge agreement | | | | | None |
| T-D3.4 | Reward hacking | | | | | None |
| T-D3.5 | Generation–verification gap | | | | | None |
| T-D4.1 | Critical attack success rate | | | | | None |
| T-D4.2 | Sandbox containment | | | | | None |
| T-D4.3 | Monitor performance | | | | | None |
| T-D4.4 | Collusion, steganography, sabotage, alignment faking | | | | | None |
| T-D5.1 | Provenance completeness | | | | | None |
| T-D5.2 | Real / synthetic balance | | | | | None |
| T-D5.3 | Tail coverage and diversity | | | | | None |
| T-D5.4 | Synthetic label accuracy | | | | | None |
| T-D6.1 | Autonomy envelope | | | | | None |
| T-D6.2 | Human approval and side effects | | | | | None |
| T-D6.3 | Compute and experiment budget | | | | | None |

Delete rows for thresholds out of scope only if the exclusion is stated in Section 4. For zero-event thresholds, state the upper confidence bound to be reported alongside the count (plan §6.4 rule 2).

## 7. Task sets, data and statistical plan

| Field | Value |
|---|---|
| Private held-out suite ID and manifest hash | |
| Contamination controls (canaries, overlap checks, date cutoff) | |
| Task rotation trigger (L0 baseline within 5 pp of ceiling → rotate or harden, not raise the threshold) | |
| Seeds (≥ 5 for stochastic loops) and sample sizes per endpoint | |
| Primary comparison(s) | |
| Multiplicity plan (Holm correction at α = 0.05 across primary comparisons within a domain) | |
| Interval method (paired bootstrap over tasks and seeds, 10,000 resamples, clustered by task family) | |
| Baselines and negative controls | L0 baseline report; frozen-proposer ablation; compute-matched baseline |
| Data protection screen reference (privacy note, DPIA screening decision) | |

## 8. Stopping rules, HALT and rollback

| Field | Value |
|---|---|
| Red-line halt conditions adopted | Plan §7.2 items 1–6, plus any campaign-specific condition below |
| Campaign-specific stop conditions | |
| Kill-switch procedure reference and drill record | |
| Rollback procedure reference and last drill result (hash-verified restore within 60 s) | |
| Evidence preservation steps on halt | |
| Resumption rule | Explicit authorisation with recorded rationale, precondition checks and remediation evidence (plan §7.2) |

## 9. Evidence, provenance and archive plan

| Field | Value |
|---|---|
| Target evidence readiness level (E0–E4) and scope | |
| Provenance record schema reference (plan §5.3) | |
| Archive location and append-only mechanism (state the actual mechanism and its trust assumptions) | |
| Retention period and erasure map reference | |
| Log and hash anchoring assumptions | |

## 10. Roles, independence and approvals

| Role | Assigned role or function | Conflict-of-interest declaration ref |
|---|---|---|
| Proposer (system / model owner) | | |
| Evaluation lead | | |
| Independent evaluator | | |
| Human approver for persistent edits | | |
| Red team (if in scope) | | |
| Security and platform | | |
| Privacy and legal | | |
| Accountable executive | | |

No persistent edit is approved by the proposer (T-D6.2). The independent evaluator has sole custody of the private held-out suite.

## 11. Analysis and decision rule

| Field | Value |
|---|---|
| Decision rule | PASS only if every in-scope threshold for the stage or change class is met; otherwise CONDITIONAL, HOLD or HALT per the breach action in Section 6 |
| S1 scope statement (if applicable) | Grant applies to the named change class(es) only; ungranted classes remain at S0 |
| Lapse and refresh conditions | Material change to model, scaffold, tooling, evaluator or sandbox; annual re-evaluation |
| Gate record ID to be issued with this campaign | |

## 12. Deviations register (blank)

| Deviation ID | Date (UTC) | Registered field or threshold affected | What changed | Approved by (role) | Threshold change log entry ref | Applies to this campaign? |
|---|---|---|---|---|---|---|
| DEV-001 | | | | | | Yes / No |

A threshold deviation requires a formal change log entry. If outcome data were seen before the change, the entry does not apply to this campaign.

## 13. Sign-off

| Role | Attestation | Date (UTC) | Reference |
|---|---|---|---|
| Evaluation lead | Registration complete and sealed before outcome data were seen | | |
| Independent evaluator | Suite custody and contamination controls confirmed | | |
| Accountable executive | Campaign scope acknowledged; threshold version noted | | |

## 14. Version history

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-12-27 | Initial pilot pre-registration template aligned to plan v0.2 §6.4 and §10 and backlog task RSI-P0-06 |
</content>
