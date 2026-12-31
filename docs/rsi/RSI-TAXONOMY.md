# GIEN-RSI-01 — Recursive Self-Improvement Taxonomy

> **FICTIONAL GOVERNANCE SIMULATION.** GIEN and Omni-Sentinel are project constructs. This document is a proposed research and engineering taxonomy, not an adopted ISO/NIST taxonomy, regulatory classification, safety certification, or claim about a deployed autonomous system. No live telemetry or RSI experiment results are asserted.

- **Artifact ID:** GIEN-RSI-TAX-001
- **Version:** 1.0.0
- **Status:** Draft specification
- **Date:** 2026-12-26
- **Owner:** GIEN research and assurance workstream
- **Parent milestone:** GIEN-RSI-01

## 1. Purpose

This taxonomy separates ordinary AI-assisted engineering from progressively stronger claims about recursive self-improvement (RSI). It is designed to prevent a benchmark gain, prompt update, or agent-harness change from being reported as evidence of self-accelerating intelligence.

The taxonomy is intentionally claim-based and capability-neutral. A system is assigned a level only for the specific scope, version, environment, and evidence package assessed.

## 2. Definitions

| Term | Working definition |
|---|---|
| Product | The system, model, agent, or artifact whose performance is being improved. |
| Improver | The procedure that proposes, tests, selects, or applies candidate changes to a product. |
| Evaluator | The independent process that measures whether a candidate satisfies predeclared criteria. |
| Improvement loop | A bounded cycle of proposal, execution, evaluation, and retention or rejection. |
| Recursive improvement | A loop in which an accepted change affects the system or procedure responsible for a later improvement cycle. |
| Improver improvement | Evidence that a later improver performs better than an earlier improver under a controlled, matched comparison. |
| Compounding | Evidence that the improver advantage itself increases across successive generations under comparable conditions. |
| Successor | A version derived from an identified parent artifact through documented changes. |
| Consequential change | A change that can materially affect model behavior, access, safety controls, evaluation, data handling, or deployment. |

**Terminology caution:** The word *recursive* describes the structure of an improvement process; it does not, by itself, establish greater general intelligence, autonomy, or an intelligence explosion.

## 3. Claim identifiers

Every RSI report MUST identify the exact claims being tested.

| ID | Claim | Minimum evidence needed |
|---|---|---|
| C1 | Product improvement | Candidate outperforms its declared baseline on a valid evaluation. |
| C2 | Accumulation across rounds | Gains persist across a predeclared sequence; all accepted and rejected rounds are recorded. |
| C3 | Repeatability | Independent complete-loop reruns reproduce the stated effect within declared uncertainty. |
| C4 | Improver improvement | Earlier and later improvers are compared from identical starting artifacts under matched budgets and evaluation conditions. |
| C5 | Compounding | Repeated C4 comparisons show an increasing improver advantage across generations, with confounders controlled. |

A C1 result MUST NOT be represented as C4 or C5. A monotonically increasing product score is not, on its own, evidence of a better improver or compounding.

## 4. Proposed autonomy levels

These levels are a GIEN project proposal, not an existing industry or regulatory standard.

| Level | Capability boundary | Permitted operation in the initial GIEN design | Release condition |
|---|---|---|---|
| RSI-0 — Advisory | Recommends improvements; does not execute changes. | Read approved evidence and propose changes. | Human review of recommendations. |
| RSI-1 — Candidate generation | Generates patches, configurations, prompts, or experiment plans. | Write candidates to an isolated registry. | Candidate inspection before execution. |
| RSI-2 — Bounded experimentation | Executes approved experiments in an isolated environment. | Run within quotas and fixed policy boundaries. | Independent evaluation; human approval for consequential promotion. |
| RSI-3 — Iterative harness optimization | Accepted changes alter a bounded agent harness used in later experiments. | Continue only within an explicitly approved experiment envelope. | Reproducible product gains, safety review, and human release approval. |
| RSI-4 — Successor-system research | Designs or trains successor model candidates or modifies training algorithms. | Not enabled by the initial demonstrator. | Separate enhanced assurance case and explicit governance decision. |
| RSI-5 — Autonomous successor lifecycle | Selects, validates, and deploys successor systems with materially independent authority. | Not authorized by this specification. | No standing authorization; requires a separate legal, technical, and institutional decision. |

An autonomy level MUST be assigned against actual permissions and observed behavior, not a marketing description or a prompt-only declaration.

## 5. Evidence tiers

Evidence tiers describe the strength of the evidence package, not the intrinsic capability of a model.

| Tier | Name | Required evidence |
|---|---|---|
| E0 | Demonstration | A documented self-modification or self-referential action occurred. |
| E1 | Development-set product gain | A measurable gain on tasks used during development or selection. |
| E2 | Independent product evaluation | A predeclared evaluation on data or task instances unused for candidate selection. |
| E3 | Repeatable loop | E2 plus audited independent reruns of the complete loop, including failures and attrition. |
| E4 | Improver validation | E3 plus a same-start, matched-budget comparison of earlier and later improvers. |
| E5 | Compounding evidence | Repeated E4 comparisons across multiple generations show an increasing improver advantage, with appropriate uncertainty and confounder controls. |

E5 is a proposed high-evidence standard. It is not a statement that any current system has met it.

## 6. Measurement dimensions

Do not collapse all dimensions into one opaque score. Report, at minimum:

- **Capability:** task-specific quality, correctness, or utility.
- **Generalization:** performance on predeclared held-out tasks and relevant distribution shifts.
- **Efficiency:** capability per unit of separately reported resource.
- **Reliability:** variation, failure rate, and independent rerun consistency.
- **Safety:** change in defined hazard and policy-violation measures.
- **Security:** integrity of artifacts, evaluator isolation, and access boundaries.
- **Provenance:** completeness and verifiability of the parent-to-successor lineage.
- **Oversight:** consequential-change volume, review coverage, and time to review.

Resource reporting SHOULD preserve separate measures for accelerator time, energy where measured, inference and training tokens, API cost, wall-clock time, storage, and human labor. A single compute proxy MUST NOT conceal a material resource advantage.

## 7. Classification and reporting rules

1. State the tested claim IDs, system scope, base model, agent framework, tools, data, and dates.
2. State whether the base model and evaluator were fixed.
3. Identify which changes were made by the agent and which by humans.
4. Report all candidates, selection rules, rejected changes, failed runs, and missing observations.
5. Distinguish peer-reviewed publications, preprints, internal reports, and unreplicated claims.
6. Mark project-generated metrics as **SIMULATED** until they are produced by an identified, reproducible experiment.
7. Do not describe a proposed control as implemented, enforced, certified, or regulator-approved without direct evidence.

## 8. Out-of-scope conclusions

This taxonomy does not determine whether an intelligence explosion is inevitable, assign probabilities to takeoff scenarios, or certify alignment. It does not infer general intelligence from software-engineering benchmarks. Those questions require separate empirical and theoretical analyses.
