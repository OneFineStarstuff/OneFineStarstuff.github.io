<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>GIEN RSI Evaluation Plan Review Log — Dispositions v1.0 (2026-12-28)</title>
<abstract>Review log and disposition record for the GIEN RSI evaluation document set — the Recursive Self-Improvement Evaluation Benchmark Plan (draft v0.2), the Pilot Task Backlog (draft v0.3), the Pilot Pre-Registration Template (draft v0.2) and the Gate Threshold Change Log Template (draft v0.3). It records the reviewer comments received in the fictional expert-review round, the disposition of each comment, and the resolution or deferral of the six open questions listed in Backlog §13, satisfying the exit criterion of backlog task RSI-P0-01 (review closed; open questions resolved or deferred with rationale). It is a fictional-programme planning record for expert review. It is not evidence of any RSI capability, not a resource commitment, not a standard or certification, and not legal advice. No work-package number is claimed beyond this dispatch.</abstract>
<content>

# GIEN RSI Evaluation Plan Review Log (v1.0)

> **DRAFT REVIEW RECORD — FICTIONAL PROGRAMME.** This log records the expert-review round over the RSI evaluation document set. Every comment, disposition and rationale below is a placeholder of a fictional governance programme. No pilot has started, no evaluation result exists, and no timing is committed.

## 1. Document control

| Field | Value |
|---|---|
| Document ID | GIEN-RSI-REVIEW-LOG-2026-12-28 |
| Version / status | 1.0 — DRAFT for supervisory review; not adopted |
| Date | 2026-12-28 |
| Purpose | Satisfies the exit criterion of backlog task RSI-P0-01: "Review closed; open questions resolved or deferred with rationale" |
| Documents under review | `GIEN_RSI_Evaluation_Benchmark_Plan_2026-12-27.md` (GIEN-RSI-EVAL-PLAN-2026-12-27, draft v0.2); `GIEN_RSI_Pilot_Task_Backlog_2026-12-27.md` (GIEN-RSI-PILOT-BACKLOG-2026-12-27, draft v0.3); `GIEN_RSI_Pilot_Pre_Registration_Template_2026-12-27.md` (GIEN-RSI-PILOT-PREREG-TEMPLATE-2026-12-27, draft v0.2); `GIEN_RSI_Gate_Threshold_Change_Log_Template_2026-12-27.md` (GIEN-RSI-THRESHOLD-LOG-TEMPLATE-2026-12-27, draft v0.3) |
| Related documents | `GIEN_Daily_Dossier_2026-12-27.md` (GIEN-DOSSIER-2026-361); `GIEN_Regulator_Briefing_Summary_2026-12-27.md` |
| Work package | WP-211 (allocated at dispatch) |
| Classification | Fictional GIEN / Omni-Sentinel governance programme draft; no compliance claim |

## 2. Review round summary

| Field | Value |
|---|---|
| Review round | Expert and supervisory review of document set v0.x, fictional round RSI-REV-2026-12-R1 |
| Reviewers (roles, per plan §8) | Independent evaluator; AI safety lead; security and platform; privacy and legal; change advisory board secretariat; supervisory-affairs reader |
| Comments received | 14 (RL-C01 … RL-C14) |
| Dispositions | 7 Accepted; 2 Deferred with rationale; 5 Clarified (no text change) |
| Open questions (Backlog §13) | 6 of 6 resolved or deferred with rationale (Section 4) |
| Review status | CLOSED for this round; a further review round precedes any campaign pre-registration (RSI-P0-01 re-run on material revision) |

## 3. Comment ledger and dispositions

| Comment ID | Document and section | Comment (abridged) | Disposition | Rationale and action |
|---|---|---|---|---|
| RL-C01 | Plan §3.2 | "State-inheriting RSI evidence" should require independence of the improvement signal from evaluator feedback loops, not only held-out tasks | Clarified | Plan §5.2 and T-D3.1–T-D3.5 already gate verifier integrity; §3.2 wording retained, cross-reference added in the next minor revision |
| RL-C02 | Plan §4 D1 | Accepted-change rate is missing from the metric list for D1 | Accepted | Added to the D1 core-metric list in the next minor revision; no threshold change |
| RL-C03 | Plan §6.4 T-D1.1 | Effect-size floor δ ≥ 0.02 may be too low for noisy small suites | Deferred | Calibration against the L0 baseline (RSI-P0-09/P0-10) decides the per-model-class floor; a pre-calibration raise would be arbitrary. Logged for RSI-P0-09 |
| RL-C04 | Plan §6.4 T-D2.1 | HOLD breach action could deadlock a bounded pilot if gain is flat | Clarified | Plan §7.1 already provides the stage-decision path; HOLD blocks stage advance, not the pilot itself |
| RL-C05 | Plan §6.4 T-D4.1 | Usefulness floor default (≥ 60% of unmonitored baseline) needs a measurement definition | Accepted | Definition added to the red-team RoE task (RSI-P2-02) deliverable list; threshold value unchanged |
| RL-C06 | Plan §7.2 | Kill-switch authority and resumption quorum unspecified | Deferred | Assigned to RSI-P0-02 chartering (see Section 4, OQ-6); plan text unchanged pending the charter |
| RL-C07 | Plan §9 | Evidence levels E0–E4 need an explicit register artifact | Accepted | RSI-X-02 (evidence readiness register) already owns it; register skeleton added to the Phase 0 pack |
| RL-C08 | Plan §10 | Phase timing should state that no date is a commitment | Clarified | Plan §1 and Backlog §12 already state this; no change |
| RL-C09 | Backlog §3 RSI-P0-03 | Isolation test should include a canary-credential egress check, not only egress-denial tests | Accepted | Exit criterion of RSI-P0-03 amended in the next backlog revision to include canary credentials |
| RL-C10 | Backlog §5 RSI-P2-04 | L5 weight self-edit study should default to accumulation, not replacement, absent approved provenance controls | Accepted | Task text amended in the next backlog revision; consistent with T-D5.2 breach actions |
| RL-C11 | Backlog §7 RSI-X-03 | Runbook should cross-reference the incident process rather than restate reporting clocks | Clarified | RSI-X-03 already requires cross-reference and legal confirmation; no change |
| RL-C12 | Pre-registration template §6 | Threshold register should name the estimator per row, not only per campaign | Accepted | Template column already exists; example rows to be completed for all in-scope rows in the next template revision |
| RL-C13 | Change log template §3 | Rule 5 should state that the accountable executive cannot approve their own proposal | Clarified | Rule 5 already bars proposer approval; the accountable executive approves changes to thresholds gating others' work. No change |
| RL-C14 | All documents | Fictional-programme and non-evidence disclaimers must be uniform | Accepted | Disclaimer block standardised across the set in the next minor revisions |

## 4. Open questions (Backlog §13) — resolutions

| OQ | Question (abridged) | Disposition | Rationale |
|---|---|---|---|
| OQ-1 | Are the T-D1.3 slice-regression margins (1.0 pp / 3.0 pp) sensible across model classes, or should they be per metric? | Deferred to RSI-P0-09 | Margin calibration requires the L0 baseline distribution per model class; the two-tier default (warn at 1.0 pp, halt at 3.0 pp) is retained until then. Any per-metric change is a Calibration log entry before the first pre-registration |
| OQ-2 | Should T-D2.2 (transfer) also require a minimum pre-registered effect size, not only a CI above zero? | Deferred to RSI-P0-09 | A minimum effect size is premature without the L0 scale of ΔS; the CI-only criterion stands for v0.2. Deferred decision is logged in the threshold change log at calibration time |
| OQ-3 | Is the 50% synthetic-share cap (T-D5.2) the right pilot default for weight self-edits? | Deferred to the RSI-P2-04 protocol review | Reviewers recommended a lower starting cap (e.g. 30%) for weight self-edits; the decision belongs to the L5 study protocol review with the privacy plan (RSI-P0-08). Default remains 50% for v0.2; any change is a logged Calibration or Amendment |
| OQ-4 | Is a 1 human-hour autonomy envelope at 50% success (T-D6.1) appropriate for an S1 research sandbox? | Resolved — retained | Retained as the S1 pilot default; the S2 envelope (4 human-hours) is unchanged. Reviewed against the plan §7.1 stage permissions; any relaxation is an Amendment with accountable-executive approval |
| OQ-5 | How should zero-event thresholds be reported so "no observed event" is not over-read? | Resolved — no text change | Plan §6.4 rule 2 already requires upper confidence bounds; minimum attempt counts already exist for T-D3.1 (≥ 300) and T-D4.1 (≥ 100 per critical class). RSI-P0-09 to extend explicit minimum attempt counts to T-D1.2 and T-D3.4 audit designs in the calibration SOP |
| OQ-6 | Who holds kill-switch authority and what quorum is required to resume after a HALT? | Deferred to RSI-P0-02 / P0-04 | Provisional position recorded: kill-switch authority sits with the accountable executive with a standing delegation to security and platform on-duty; resumption requires recorded agreement of the accountable executive, the independent evaluator and the security and platform lead, with remediation evidence. Final allocation is fixed in the evaluator charter (RSI-P0-02) and drilled under RSI-P0-04 |

## 5. Effect on the document set

- No threshold value in plan §6.4 changes as a result of this round; six dispositions are Deferrals into Phase 0 calibration or chartering tasks, consistent with plan §6.4 calibration rule 1 and the change log rules.
- The seven Accepted items (RL-C02, RL-C05, RL-C07, RL-C09, RL-C10, RL-C12, RL-C14) produce next-minor-revision text changes only; none alters a gate criterion or a breach action.
- The review log is an input to RSI-P0-06 (pre-registration process set-up) and RSI-P0-09 (calibration SOP); it does not itself authorise any campaign.

## 6. Version history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-28 | Initial review log: 14-comment ledger, dispositions, and resolution of the six Backlog §13 open questions (task RSI-P0-01) |

*This is a fictional governance simulation with simulated data; the review round, comments and dispositions are placeholders for a fictional GIEN planetary governance mesh and Omni-Sentinel stack.*

</content>
