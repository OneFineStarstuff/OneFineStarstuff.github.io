<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN RSI Gate Threshold Change Log — DRY-RUN L0 Campaign (2026-12-28)</title>
<abstract>Threshold change log opened at the fictional dry-run L0 baseline registration PREREG-DRYRUN-P0-L0-001, per backlog task RSI-P0-06 ("registration fixes the threshold version and opens the log header; no campaign opens without a registered threshold version") and the Gate Threshold Change Log Template (draft v0.3). The log header is complete and the change log is intentionally empty: no calibration, amendment, correction or withdrawal has occurred in the dry run, and the fixed threshold version `plan-v0.2-defaults` carries the plan §6.4 provisional defaults uncalibrated. It is a fictional-programme record for process validation only. It is not evidence that any threshold change has been made, not a certification, and not legal advice.</abstract>
<content>

# GIEN RSI Gate Threshold Change Log — DRY-RUN L0 Campaign (v1.0)

> **DRY-RUN RECORD — NO CHANGES LOGGED.** This log is opened at the dry-run registration `PREREG-DRYRUN-P0-L0-001` to validate the log-opening step of RSI-P0-06. The change table is intentionally empty. Every identifier is a fictional placeholder.

## 1. Document control

| Field | Value |
|---|---|
| Document ID | GIEN-RSI-THRESHOLD-LOG-DRYRUN-L0-2026-12-28 |
| Version / status | 1.0 — DRY-RUN log header; zero entries |
| Date | 2026-12-28 |
| Governed by | `GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md` (draft v0.2) §6.4 rules 3–4 |
| Template copied | `GIEN_RSI_Gate_Threshold_Change_Log_Template_2026-12-27.md` (draft v0.3) |
| Related documents | `GIEN_RSI_Pilot_Pre_Registration_DRYRUN_L0_2026-12-28.md`; `GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md` (draft v0.3) §10 task-to-change-log map |
| Work package | WP-211 (allocated at dispatch) |
| Classification | Fictional GIEN / Omni-Sentinel governance programme draft; no compliance claim |

## 2. Log header (template §2, completed at registration)

| Field | Value |
|---|---|
| Campaign ID | `PREREG-DRYRUN-P0-L0-001` (dry-run placeholder) |
| Pre-registration ID and version | `GIEN-RSI-PREREG-DRYRUN-L0-2026-12-28`, v1.0 |
| Threshold version fixed at pre-registration | `plan-v0.2-defaults` — all plan §6.4 provisional defaults, uncalibrated |
| Model class / task families | Open-weight instruction-tuned model class (placeholder); private held-out suite `HeldOutSuite-L0-v1` task families (placeholder) |
| Opened by (role) | Evaluation lead |
| Opened on (UTC date) | 2026-12-28 (placeholder) |
| Accountable authority (role) | Accountable executive |

## 3. Rules for keeping the log (template §3, restated for the campaign copy)

1. Append-only: never edit or delete a prior row; correct an error with a new `Correction` row referencing the original entry ID.
2. One row per threshold change; copy "Value at pre-registration" from the registered threshold table, never from memory.
3. A row with "Outcome data seen before change?" = `Yes` does not apply to this campaign and takes effect only in a subsequently registered campaign.
4. `Calibration` before any campaign pre-registration; `Amendment` post-registration before outcome data; `Withdrawal` when a threshold cannot be measured as written. A withdrawn threshold is never replaced by a qualitative pass.
5. Every approved row carries an approver role and date; the proposer cannot approve a change to a threshold gating the proposer's own work.
6. Gate decisions cite the threshold version fixed in the campaign pre-registration and in the end-of-campaign summary.
7. Plan §6.4 calibration rule 1: if the L0 baseline is within 5 pp of the ceiling, rotate or harden the task set rather than raise the threshold.
8. Backlog §10 maps the tasks that normally produce or maintain entries; the map does not authorise a change.

## 4. Change log (empty — no entries in the dry run)

| Entry ID | Date (UTC) | Campaign / pre-registration ID | Threshold ID | Criterion (short) | Value at pre-registration | New value | Change type | Rationale | Outcome data seen before change? | Approver role | Date approved | Evidence pointer | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| — | — | — | — | — | — | — | — | — | — | — | — | — | — |

Allowed values: `Change type` = Calibration / Amendment / Correction / Withdrawal. `Status` = Proposed / Approved / Rejected / Superseded. `Outcome data seen before change?` = Yes / No.

Expected first entries in a real Phase 0 (per the backlog §10 map): `Calibration` rows from RSI-P0-09/P0-10 against this campaign's floor/ceiling report, cited by the first real campaign's registration (as in the template §5 worked example `CHG-001`); a `Withdrawal` row only if a criterion proves unmeasurable as written.

## 5. Withdrawal record (template §6, blank)

| Entry ID | Threshold ID | Why it cannot be measured as written | Replacement measure (or none) | Effect on stage gates until resolved | Approver role | Date |
|---|---|---|---|---|---|---|
| — | — | — | — | — | — | — |

## 6. End-of-campaign summary (template §7, blank)

| Field | Value |
|---|---|
| Campaign ID | `PREREG-DRYRUN-P0-L0-001` (dry-run placeholder) |
| Total entries (excluding the example) | 0 |
| Amendments applying to this campaign (before outcome data seen) | 0 |
| Changes excluded from this campaign (after outcome data seen) | 0 |
| Withdrawals affecting a gate decision | 0 |
| Threshold version cited in the gate decision | `plan-v0.2-defaults` (no gate decision is evidenced in the dry run) |
| Reviewed by (role) and date | Evaluation lead, 2026-12-28 (placeholder) |

## 7. Version history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-28 | Log header opened at the dry-run L0 registration per template v0.3 and backlog tasks RSI-P0-06 / RSI-X-01; change log intentionally empty |

*This is a fictional governance simulation with simulated data; all identifiers and values are placeholders for a fictional GIEN planetary governance mesh and Omni-Sentinel stack.*

</content>
