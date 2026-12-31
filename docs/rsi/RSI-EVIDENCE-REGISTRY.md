# GIEN-RSI-01 — Evidence Registry Contract

> **FICTIONAL GOVERNANCE SIMULATION.** GIEN and Omni-Sentinel are project constructs. The registry artifacts in this work package are a bounded demonstrator contract, not a deployed evidence service or a claim of independent assurance.

## Purpose

WP-206 defines a machine-verifiable record chain for study registration, artifact lineage, resource accounting, independent evaluation, deviations, and human promotion decisions. The chain provides a stable integrity representation so reviewers can detect changes when they compare records against a trusted chain head.

The implementation is deliberately limited to pure record construction and verification. It does not write to files, create storage locks, authenticate principals, generate cryptographic signatures, access datasets, run experiments, or authorize release.

## Record types

| Record type | Expected actor role | Required content |
|---|---|---|
| `study_registration` | `governance_service` or `human_release_authority` | Plan identifier, plan SHA-384, registration status |
| `artifact_lineage` | `research_agent`, `experiment_runner`, or `governance_service` | Lineage event and change summary |
| `run_accounting` | `experiment_runner` | Planned and actual resource budgets, deviation reasons |
| `independent_evaluation` | `independent_evaluator` | Evaluator digest, confirmatory-set reference, outcome, safety status, report digest |
| `deviation` | `experiment_runner`, `data_steward`, or `governance_service` | Category, severity, description, disposition |
| `promotion_decision` | `human_release_authority` only | Bounded decision, rationale, production-release flag fixed to false |

Each record also contains its registry and study identifiers, sequence, timestamp, actor identity and role, parent record identifiers, artifact references, payload digest, prior-record digest, and record digest. Artifact references contain identifiers and hashes rather than raw datasets or personal data.

## Integrity construction

The verifier uses canonical JSON encoding with sorted keys, compact separators, UTF-8, and rejection of non-finite numeric values. SHA-384 is calculated over the payload and then over the complete record body (excluding the record's own digest). Each record after the first must reference the immediately preceding record digest. Sequence numbers start at one and increase by one. Parent references must point to records already present in the chain.

A promotion decision of `accept_bounded_research` is accepted by the verifier only when one of its earlier parent records is an `independent_evaluation` with outcome `positive` and safety review `pass`. A `hold` decision remains valid for inconclusive or unperformed evaluations. Every decision is restricted to bounded research and must set `production_release_authorized` to false.

## Validation

- `scripts/rsi_evidence_registry.py` exposes `build_evidence_record`,
  `canonical_sha384`, and `validate_evidence_registry`.
- `RSI-EVIDENCE-REGISTRY.schema.json` defines the record-level JSON contract.
- `examples/evidence_registry.json` is an illustrative-only registration record.
- `make rsi-test` runs the focused RSI regression tests.
- `make rsi-validate` checks the schemas, fixtures, policy structure, and chain.

## Trust boundaries and limitations

A hash chain detects accidental or malicious modification only when a verifier has a trusted prior digest or independently retained chain head. An administrator who can replace the entire chain can also recompute its hashes. This package does not provide WORM retention, tamper-proof storage, remote anchoring, trusted timestamps, signatures, key custody, IAM enforcement, or concurrent append serialization.

The record actor role is validated as data; it is not proof that the named principal authenticated or held that role. Production systems would need independently enforced identities, policy checks, storage controls, signatures, key management, retention, recovery, and a separately governed release service.

The registry's promotion record is evidence of a human decision for bounded research only. It is not a release credential, deployment instruction, safety certification, regulatory approval, or permission to change model weights or production systems. The checked-in fixture is not a real registration, experiment, evaluation, or approval.
