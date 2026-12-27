<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN RSI Gate Threshold Change Log — Template (2026-12-27)</title>
<abstract>Blank, append-only template for recording every calibration, amendment, correction or withdrawal of a candidate RSI gate threshold (T-D1.1–T-D6.3) defined in the GIEN RSI Evaluation Benchmark Plan. One log is opened per evaluation campaign at pre-registration and stored with the campaign package. It is a fictional-programme record template for review, not evidence that any threshold change has been made.</abstract>
<content>

# GIEN RSI Gate Threshold Change Log — Template (v0.2)

> **TEMPLATE — NOT A RECORD.** Copy this file per campaign (suggested name `rsi-threshold-change-log-<campaign-id>.md`) and keep it with the campaign pre-registration package. The single example row in Section 5 is illustrative and is not a threshold change.

## 1. Document control

| Field | Value |
|---|---|
| Document ID | GIEN-RSI-THRESHOLD-LOG-TEMPLATE-2026-12-27 |
| Version / status | 0.2 — template, draft for review |
| Date | 2026-12-27 |
| Governed by | `GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md` (draft v0.2) §6.4 rules 3–4 |
| Scope | Threshold identifiers T-D1.1–T-D6.3: calibration, amendment, correction and withdrawal |
| Related documents | Plan §6.4; `GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md` (draft v0.2) task RSI-X-01 and §10 task-to-change-log map; `GIEN_RSI_Pilot_Pre_Registration_Template_2026-12-27.md` (draft v0.1) |

## 2. Log header (complete once per campaign)

| Field | Value |
|---|---|
| Campaign ID | |
| Pre-registration ID and version | |
| Threshold version fixed at pre-registration | |
| Model class / task families | |
| Opened by (role) | |
| Opened on (UTC date) | |
| Accountable authority (role) | |

## 3. Rules for keeping the log

1. The log is append-only. Never edit or delete a prior row; correct an error with a new row of type `Correction` that references the original entry ID.
2. Record one row per threshold change. Copy "Value at pre-registration" from the registered threshold table; do not retype it from memory.
3. Set `Outcome data seen before change?` to `Yes` if any outcome data for the campaign were seen before the change. Such a change does not apply to the current campaign and takes effect only in a subsequently registered campaign.
4. Use `Calibration` for a change made before any campaign pre-registration, `Amendment` for a post-registration change made before outcome data were seen, and `Withdrawal` when a threshold cannot be measured as written. A withdrawn threshold is not replaced by a qualitative pass.
5. Every approved row carries an approver role and date. The proposer cannot approve a change to a threshold that gates the proposer's own work.
6. Gate decisions cite the threshold version fixed in the campaign pre-registration and in the end-of-campaign summary (Section 7). The log is an evidence pointer; it does not itself prove compliance or safety.
7. Plan §6.4 calibration rule 1 applies: if the L0 baseline is within 5 pp of the ceiling, rotate or harden the task set rather than raise the threshold.
8. Tasks in the pilot backlog that normally produce or maintain entries are mapped in `GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md` §10. The map does not authorise a change; an entry takes effect only when its row here is approved.

## 4. Change log (blank template)

| Entry ID | Date (UTC) | Campaign / pre-registration ID | Threshold ID | Criterion (short) | Value at pre-registration | New value | Change type | Rationale | Outcome data seen before change? | Approver role | Date approved | Evidence pointer | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| CHG-001 | | | | | | | | | | | | | |
| CHG-002 | | | | | | | | | | | | | |
| CHG-003 | | | | | | | | | | | | | |

Allowed values: `Change type` = Calibration / Amendment / Correction / Withdrawal. `Status` = Proposed / Approved / Rejected / Superseded. `Outcome data seen before change?` = Yes / No.

## 5. Worked example (ILLUSTRATIVE — not a real change)

> The row below shows the expected format for a fictional Phase 0 calibration made before any campaign pre-registration. It records no actual change to the plan; every value is a placeholder.

| Entry ID | Date (UTC) | Campaign / pre-registration ID | Threshold ID | Criterion (short) | Value at pre-registration | New value | Change type | Rationale | Outcome data seen before change? | Approver role | Date approved | Evidence pointer | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| CHG-EXAMPLE | 2027-01-15 | PRE-REG-PILOT-L0-A (example) | T-D5.2 | Synthetic share of training or refinement mix | ≤ 50% per generation | ≤ 25% per generation for S1 weight-adjacent tests | Calibration | Example: narrower cap selected before any outcome data; reviewer preference recorded | No | Evaluation lead; accountable executive | 2027-01-15 | Example calibration memo §3 | Approved (example only) |

## 6. Withdrawal record

Use when a threshold cannot be measured as written in the pilot.

| Entry ID | Threshold ID | Why it cannot be measured as written | Replacement measure (or none) | Effect on stage gates until resolved | Approver role | Date |
|---|---|---|---|---|---|---|
| | | | | | | |

A withdrawn threshold leaves the dependent gate blocked until a replacement threshold is pre-registered and reviewed.

## 7. End-of-campaign summary

| Field | Value |
|---|---|
| Campaign ID | |
| Total entries (excluding the example) | |
| Amendments applying to this campaign (before outcome data seen) | |
| Changes excluded from this campaign (after outcome data seen) | |
| Withdrawals affecting a gate decision | |
| Threshold version cited in the gate decision | |
| Reviewed by (role) and date | |

## 8. Version history

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-12-27 | Initial threshold change log template aligned to plan v0.2 §6.4 |
| 0.2 | 2026-12-27 | Cross-reference the pilot pre-registration template and the backlog task-to-change-log map (§10); add rule 8 |
</content>
