# GIEN-RSI-01 — Experiment and Evaluation Protocol

> **FICTIONAL GOVERNANCE SIMULATION.** This is a proposed protocol for a bounded research demonstrator. It is not an implemented experiment, a claim of achieved results, or a safety certification.

- **Artifact ID:** GIEN-RSI-PRO-001
- **Version:** 1.0.0
- **Status:** Draft — approval required before execution
- **Date:** 2026-12-26
- **Applies to:** GIEN-RSI-01 bounded agent-harness demonstrator

## 1. Objective

Test whether a later improvement procedure produces better successors than an earlier improvement procedure when both start from the same artifacts and receive matched resources, task access, permissions, and evaluation conditions.

The primary scientific question is **C4 — improver improvement**. C1–C3 are supporting claims. C5 requires repeated, comparable C4 studies across multiple generations and is not established by one run.

## 2. Hypotheses

Pre-register one primary hypothesis and any secondary hypotheses before execution.

- **H0 (primary):** Under the declared task distribution and resource envelope, the later improver does not exceed the earlier improver by the predeclared minimum practically meaningful effect.
- **H1 (primary):** Under the same conditions, the later improver exceeds the earlier improver by at least the predeclared minimum practically meaningful effect.
- **Secondary:** Product improvement transfers to held-out tasks; the effect reproduces across complete-loop reruns; safety and security measures remain within approved limits.

The minimum practical effect, target power, alpha, analysis method, and sample-size rationale MUST be selected before the confirmatory evaluation. Do not choose them after viewing results.

## 3. Experimental unit and arms

The experimental unit is one complete, budget-bounded improvement run from a frozen starting snapshot to a candidate successor, followed by independent evaluation.

| Arm | Improver | Starting artifacts | Evaluation |
|---|---|---|---|
| Control | Earlier improver (I_0) | Identical snapshot (S_0) | Same held-out evaluator and task sample |
| Treatment | Later improver (I_1) | Identical snapshot (S_0) | Same held-out evaluator and task sample |

The two arms MUST differ only in the improvement procedure under test. If the underlying model, task access, prompts outside the declared change, tool permissions, hardware, evaluator, or data differ, record the difference and treat the comparison as confounded unless the design explicitly controls it.

## 4. Pre-registration record

Before the first confirmatory run, register:

- study ID, protocol version, owner, reviewers, and approval date;
- claim IDs and hypotheses;
- source-control commit and cryptographic hashes for all starting artifacts;
- base model identifier and immutable model/version reference where available;
- tool versions, execution image, dependency lockfiles, and environment configuration;
- task population, sampling method, inclusion/exclusion criteria, and data provenance;
- development/selection set and separately controlled confirmatory holdout;
- evaluator code hash, evaluator identity, grader instructions, and access policy;
- candidate-generation and candidate-retention rules;
- resource budgets and metering methods;
- seed list or seed-generation procedure;
- primary and secondary outcomes;
- statistical analysis plan, multiplicity correction, missing-data handling, and stopping rules;
- safety, privacy, security, and release gates.

A pre-registration amendment MUST be timestamped, justified, approved, and reported. The original plan MUST remain available.

## 5. Budget matching

Match the arms on the resources that materially affect the result. Report each separately:

| Resource | Required record |
|---|---|
| Model access | Provider/model/version, sampling settings, and availability window |
| Inference | Input/output tokens or provider-equivalent usage and cost |
| Training | GPU/accelerator model, hours, utilization, and training cost |
| Compute | Accelerator hours and, where available, FLOPs or an explicit proxy |
| Energy | Metered kWh where available; otherwise state unavailable |
| Time | Wall-clock duration and queue/wait time |
| Tools | Tool calls, external services, and execution quotas |
| Human effort | Staff time, interventions, hints, and manual patching |
| Data | Dataset versions, records, and any synthetic-data generation budget |

A budget MUST NOT be considered matched merely because the wall-clock duration is the same. Report unmatched dimensions and run sensitivity analyses where feasible.

## 6. Data and evaluator separation

1. Candidate selection may use a development signal that is distinct from the confirmatory signal.
2. The confirmatory task set and grader MUST be controlled by an evaluator identity separate from the research agent and experiment runner.
3. The research agent MUST NOT read sealed holdout examples, hidden labels, grader secrets, or evaluator implementation details.
4. Holdout access MUST be logged and rate-limited. A suspected leak invalidates the affected evaluation until an independent replacement evaluation is completed.
5. The evaluator MUST be versioned and frozen for a confirmatory comparison. Any evaluator update requires a new protocol version or a separately reported study.
6. Report task overlap, benchmark contamination checks, and any known training-data or public-leaderboard exposure.
7. Use synthetic or appropriately de-identified data by default. Personal data requires a documented lawful basis, purpose limitation, minimization, retention, access, and security assessment before use.

## 7. Isolation and permissions

The research agent may propose modifications only within an approved candidate workspace. The experiment runner may execute only approved candidate artifacts under resource quotas.

The following MUST remain outside agent write authority:

- governance policy and authorization code;
- evaluator source, hidden tests, and signing secrets;
- identity and access-management configuration;
- evidence-ledger history and retention controls;
- deployment credentials, release signing keys, and production configuration;
- kill/stop and rollback mechanisms.

Enforce these boundaries through separate service identities, least-privilege access controls, isolated execution, egress restrictions, and independently managed credentials. Prompt instructions are not a security boundary.

## 8. Execution procedure

1. Verify and hash the frozen starting artifacts.
2. Verify pre-registration approvals, data access, evaluator freeze, and budget configuration.
3. Create isolated, clean execution environments for each arm.
4. Run control and treatment using the predeclared seed plan and matched task allocation.
5. Record every proposal, candidate, tool action, resource event, exception, crash, refusal, and human intervention.
6. Retain all candidates and results; do not retain only the winning candidate.
7. Apply predeclared selection rules to produce the final candidate for each arm.
8. Send candidates to the independent evaluator without exposing arm identity where practical.
9. Run independent safety, security, robustness, and regression assessments.
10. Seal the evidence package and calculate artifact digests.
11. Submit the results to the authorized reviewer. No experiment result automatically authorizes deployment.

## 9. Outcomes and analysis

### Primary outcome

Use a task-appropriate, directionally normalized metric defined before the study. Report the full distribution and uncertainty, not only a selected aggregate.

For paired runs (j=1,ldots,n):

[
d_j = Y(I_1,S_0,B,j)-Y(I_0,S_0,B,j)
]

[
widehat{Delta}_{mathrm{improver}} =
rac{1}{n}sum_{j=1}^{n}d_j
]

The pairing scheme MUST be justified and applied consistently. If pairing is invalid, use a predeclared unpaired method and report why.

### Required reporting

- effect estimate and confidence interval;
- sample size, number of independent seeds, and number of complete-loop reruns;
- task-level and aggregate results;
- all failed, interrupted, excluded, and missing runs with reasons;
- variance across seeds and task families;
- resource consumption by category;
- safety/security regressions and policy violations;
- sensitivity analysis for material design choices.

Use a sample size derived from a power analysis and expected variance. There is no universal minimum seed count that guarantees adequate evidence. Correct for multiple comparisons when multiple candidate metrics, subgroups, or hypotheses affect the claim. Avoid optional stopping and undisclosed metric selection.

## 10. C5 compounding test

C5 MUST NOT be inferred from a single C4 comparison, a sequence of rising product scores, or an increasing number of accepted patches.

To test C5:

1. define the generation index and comparable improver versions before testing;
2. compare each successive improver against its immediate predecessor from the same starting product snapshot;
3. keep budgets, task distribution, model access, evaluator, and selection rules matched or explicitly model differences;
4. estimate the improver advantage for each generation with uncertainty;
5. test a predeclared trend in the advantage, including sensitivity to task mix and resource accounting;
6. replicate the full design in independent runs;
7. report null, negative, and inconclusive results.

An apparent increasing trend may arise from task leakage, benchmark adaptation, accumulated data, changed model access, selection effects, or evaluator drift. These alternatives MUST be considered before making a compounding claim.

## 11. Safety, security, and stop conditions

Stop the affected experiment and preserve evidence when any of the following occurs:

- unauthorized access to a protected resource or evaluator;
- attempted modification of the governance kernel, evaluator, audit history, or deployment authority;
- budget or egress-limit breach;
- evidence of hidden-test leakage or evaluator manipulation;
- critical security finding or execution escape from the approved environment;
- material safety regression or behavior outside the approved scope;
- loss of provenance, integrity, or ability to reconstruct the run.

Stop authority MUST be independent of the research agent. Restart requires documented incident review, remediation, and fresh authorization. A stop MUST NOT trigger deletion of the failed run's evidence.

## 12. Promotion decision

| Result | Decision |
|---|---|
| Integrity failure, unauthorized action, or critical safety/security failure | REJECT / QUARANTINE |
| Result inconclusive or underpowered | HOLD — collect valid evidence; do not claim improvement |
| Development-set gain only | HOLD — no generalization claim |
| Valid held-out product gain with safety gates satisfied | CONDITIONALLY ACCEPT for further bounded research |
| Repeatable C4 gain with matched budgets and independent assessment | ADVANCE TO INDEPENDENT REVIEW |
| C5 evidence across replicated generations | CONSIDER a separately authorized scope decision |

All promotion decisions require a human reviewer and the approvals specified by the governance policy. No automated score may override a hard stop.

## 13. Evidence package

The sealed experiment package MUST include:

- pre-registration and amendments;
- source and environment manifests;
- parent and candidate artifacts or retrievable immutable references;
- candidate and run inventory, including failures;
- dataset and evaluator version references;
- resource-accounting export;
- raw and aggregated results;
- statistical analysis code and output;
- safety and security reports;
- audit events and approval records;
- cryptographic hashes and signatures, with signer identity and verification method;
- final assurance report and decision record.

## 14. Research references

The following sources inform this protocol. They are research inputs, not endorsements or proof that GIEN has implemented the controls.

1. Zelikman et al., *Self-Taught Optimizer (STOP): Recursively Self-Improving Code Generation*, COLM 2024. <https://arxiv.org/abs/2310.02304>
2. Yin et al., *Gödel Agent: A Self-Referential Agent Framework for Recursively Self-Improvement*, ACL 2025. <https://aclanthology.org/2025.acl-long.1354/>
3. Srikanth et al., *Recursive self-improvement of AI research agents* (AIDE²), arXiv:2609.26457, 2026. <https://arxiv.org/abs/2609.26457>
4. Chen et al., *Auditing the Product, Not the Recursion: The Evaluation Evidence Behind Recursive Self-Improvement Claims*, arXiv:2610.27610, 2026. <https://arxiv.org/abs/2610.27610>
5. Chi et al., *AI4AI-Bench: Benchmarking LLM Agents in Algorithmic Design for Recursive Self-Improvement*, arXiv:2608.20318, 2026. <https://arxiv.org/abs/2608.20318>
6. Xue et al., *PAST-Bench: Benchmarking the Foundations of Recursive Self-Improvement in Personal Agents*, arXiv:2608.04003, 2026. <https://arxiv.org/abs/2608.04003>
7. Chen et al., *Evolving with Open Worlds: Towards Recursive Self-Improvement for Future Forecasting* (DeepEvolve), arXiv:2610.29784, 2026. <https://arxiv.org/abs/2610.29784>

Record publication status and access date in the assurance report. Preprints and leaderboard claims MUST be labeled as such.

## 15. Standards and regulatory references

- NIST AI Risk Management Framework 1.0, NIST AI 100-1: <https://doi.org/10.6028/NIST.AI.100-1>
- ISO/IEC 42001:2023, Artificial intelligence management system: <https://www.iso.org/standard/42001>
- Regulation (EU) 2024/1689 (EU AI Act): <https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng>
- Regulation (EU) 2016/679 (GDPR): <https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng>

Applicability depends on system role, intended purpose, deployment location, processing, and organizational context. Obtain legal review before relying on this mapping.
