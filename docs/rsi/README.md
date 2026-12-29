# GIEN-RSI-01 — Evidence-First Recursive Self-Improvement

> **FICTIONAL GOVERNANCE SIMULATION.** GIEN and Omni-Sentinel are project constructs. This package is a proposed specification and does not represent a deployed autonomous RSI system, live telemetry, regulatory approval, or completed independent assurance.

## Purpose

GIEN-RSI-01 defines a bounded demonstrator for testing whether a later AI improvement procedure produces better successors than an earlier procedure under matched starting conditions, matched resources, independent evaluation, and enforceable governance boundaries.

The first milestone is evidence infrastructure, not increased autonomy.

## Package contents

| Artifact | Purpose |
|---|---|
| [RSI-TAXONOMY.md](RSI-TAXONOMY.md) | Claim identifiers, autonomy levels, and evidence tiers. |
| [RSI-EXPERIMENT-PROTOCOL.md](RSI-EXPERIMENT-PROTOCOL.md) | Pre-registration, same-start comparison, budget matching, evaluation, statistics, and promotion rules. |
| [RSI-EXPERIMENT.schema.json](RSI-EXPERIMENT.schema.json) | Proposed machine-readable experiment-record contract. |
| [RSI-GOVERNANCE-POLICY.yaml](RSI-GOVERNANCE-POLICY.yaml) | Declarative policy specification; not yet executable or enforced. |
| [RSI-THREAT-MODEL.md](RSI-THREAT-MODEL.md) | Assets, trust boundaries, threat register, and required controls. |
| [RSI-ASSURANCE-REPORT-TEMPLATE.md](RSI-ASSURANCE-REPORT-TEMPLATE.md) | Blank report structure for independent evaluation. |\n| [examples/matched_budget_study.json](examples/matched_budget_study.json) | Non-executed C4 study fixture for a deterministic matched-budget plan. |\n| `scripts/rsi_experiment_plan.py` and `scripts/create_rsi_experiment_plan.py` | Validates a pre-registration and produces a deterministic plan-only manifest; never executes agents or code. |

## Create a plan-only manifest\n\nRun the following command from the repository root:\n\n```bash\npython scripts/create_rsi_experiment_plan.py \\\n  --input docs/rsi/examples/matched_budget_study.json \\\n  --output /tmp/gien-rsi-plan.json\n```\n\nThe output records matched starting artifacts, base model, evaluator, resource\nbudget, datasets, and paired seeds. It is a pre-registration artifact only; it\ndoes not execute experiments, launch tools, or authorize candidate promotion.\n\n## Key engineering decision

The research agent may propose candidate changes inside a bounded experiment environment. It MUST NOT have write access to the governance kernel, evaluator, confirmatory datasets, access-control configuration, signing credentials, evidence history, or production deployment authority.

These boundaries must be enforced using separate identities, least-privilege permissions, isolation, external quotas, and independent release credentials. Prompt instructions alone are not controls.

## Research basis and evidence limits

The following sources inform the design. Preprints are labeled as preprints; reported results are not independent replications unless explicitly stated.

1. Zelikman et al., *Self-Taught Optimizer (STOP): Recursively Self-Improving Code Generation*, COLM 2024. Demonstrates improvement of an LM-calling scaffolding program while the underlying model remains unchanged. <https://arxiv.org/abs/2310.02304>
2. Yin et al., *Gödel Agent: A Self-Referential Agent Framework for Recursively Self-Improvement*, ACL 2025. <https://aclanthology.org/2025.acl-long.1354/>
3. Srikanth et al., *Recursive self-improvement of AI research agents* (AIDE²), arXiv:2609.26457, September 22, 2026. Reports seven accepted harness improvements during an eight-day run and transfer to held-out benchmarks. Its ignition comparison used three seeds per arm and was explicitly inconclusive about whether the evolved agent was a better outer-loop improver. <https://arxiv.org/abs/2609.26457>
4. Chen et al., *Auditing the Product, Not the Recursion: The Evaluation Evidence Behind Recursive Self-Improvement Claims*, arXiv:2610.27610, October 20, 2026. Surveys 114 eligible studies, including 90 self-described RSI studies, and identifies gaps in full-loop reruns and same-start, matched-budget improver comparisons. <https://arxiv.org/abs/2610.27610>
5. Chi et al., *AI4AI-Bench: Benchmarking LLM Agents in Algorithmic Design for Recursive Self-Improvement*, arXiv:2608.20318, August 20, 2026. Tests algorithm-design edits across ten frozen research repositories. <https://arxiv.org/abs/2608.20318>
6. Xue et al., *PAST-Bench: Benchmarking the Foundations of Recursive Self-Improvement in Personal Agents*, arXiv:2608.04003, August 4, 2026. Tests whether retained experience improves later fresh-session task performance with matched persistence controls. <https://arxiv.org/abs/2608.04003>
7. Chen et al., *Evolving with Open Worlds: Towards Recursive Self-Improvement for Future Forecasting* (DeepEvolve), arXiv:2610.29784, October 21, 2026. Studies forecasting agents that evolve with outcomes in a changing environment. <https://arxiv.org/abs/2610.29784>

**Interpretation:** Product improvement, accumulation, repeatability, improvement of the improver, and compounding are distinct claims. A rise in final benchmark score does not by itself prove that the recursive improvement process became better.

## Standards and regulatory references

- NIST AI Risk Management Framework 1.0, NIST AI 100-1: <https://doi.org/10.6028/NIST.AI.100-1>
- ISO/IEC 42001:2023: <https://www.iso.org/standard/42001>
- EU AI Act, Regulation (EU) 2024/1689: <https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng>
- GDPR, Regulation (EU) 2016/679: <https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng>

Applicability depends on the actual system and organizational context. This package is not a conformity assessment or legal opinion.

## Implementation order

1. Approve the taxonomy and experiment protocol.
2. Implement the experiment registry and artifact provenance.
3. Separate evaluator, data-steward, runner, governance, and release identities.
4. Implement and test the policy gates; the YAML file is only a specification until then.
5. Run bounded same-start, matched-budget experiments.
6. Produce an assurance report with all failed and inconclusive results included.
7. Consider scope expansion only through a separate human governance decision.

## Validation status

- JSON syntax for the schema: to be validated in CI.
- JSON Schema meta-validation and example-instance validation: to be added to CI.
- YAML parsing and policy linting: to be validated in CI.
- Markdown lint: to be run through repository governance documentation checks.
- Runtime enforcement: NOT IMPLEMENTED BY THIS DOCUMENTATION PACKAGE.
- Experiment results: NONE ASSERTED.
- Production deployment: NOT AUTHORIZED.

## Validation

- Run `make rsi-validate` to validate the JSON Schema, non-executed example
  record, and declarative policy structure.
- Run `make rsi-test` for focused regression tests, or `make rsi-check`
  for both.
- The validator does not enforce runtime controls or execute RSI experiments.


## Evidence registry (WP-206)

- [RSI-EVIDENCE-REGISTRY.md](RSI-EVIDENCE-REGISTRY.md) describes the
  hash-chained record contract and its limitations.
- [RSI-EVIDENCE-REGISTRY.schema.json](RSI-EVIDENCE-REGISTRY.schema.json)
  defines the record-level schema.
- [examples/evidence_registry.json](examples/evidence_registry.json) is
  illustrative-only validation data; it is not evidence of an executed study.

The registry verifier detects edits relative to the presented chain, but does
not provide WORM storage, signing, identity authentication, or deployment
authority. Human promotion records cannot authorize production release.


## External anchor contract (WP-207)

- [RSI-EXTERNAL-ANCHOR-CONTRACT.md](RSI-EXTERNAL-ANCHOR-CONTRACT.md) specifies a provider-neutral chain-head statement, signing, independent timestamp, external retention receipt, and read-back verification protocol.
- [RSI-EXTERNAL-ANCHOR.schema.json](RSI-EXTERNAL-ANCHOR.schema.json) defines the design-only readiness record and future receipt envelope.
- [examples/external_anchor_readiness.json](examples/external_anchor_readiness.json) remains explicitly `design_only`: provider, identity, deployment, signing, timestamp, retention, and verification are not configured.

The contract is a design artifact only. It does not create an external anchor, configure OIDC, store signing keys, enforce WORM retention, or authorize deployment.

## Provider selection and adapter acceptance (WP-208)

- [RSI-ADAPTER-SELECTION-AND-ACCEPTANCE.md](RSI-ADAPTER-SELECTION-AND-ACCEPTANCE.md) defines mandatory provider eligibility gates, an evidence-backed weighted scorecard, provider-neutral adapter operations, conformance tests, and staged acceptance ownership.
- Provider selection remains **NOT SELECTED**. OIDC, signing, trusted time, retention, external verification, and adapter deployment remain unconfigured or unimplemented.
- The score threshold is a proposed internal project decision rule, not an ISO/IEC 42001, NIST AI RMF, or GDPR requirement.
- The conformance test plan is specified but **NOT EXECUTED**. No external receipt, WORM control, production deployment, or release authority is claimed.
