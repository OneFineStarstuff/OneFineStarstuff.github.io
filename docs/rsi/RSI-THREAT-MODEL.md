# GIEN-RSI-01 — Threat Model

> **FICTIONAL GOVERNANCE SIMULATION.** This is a proposed threat model for a bounded research demonstrator. Threats and controls require implementation-specific validation; this document does not establish that any control is deployed.

- **Artifact ID:** GIEN-RSI-THR-001
- **Version:** 1.0.0
- **Status:** Draft
- **Date:** 2026-12-26

## 1. System boundary

The assessed system contains a research agent, experiment orchestrator, candidate registry, isolated execution environment, independent evaluator, governance service, evidence ledger, human release authority, and release service.

The initial scope is offline or sandboxed agent-harness experimentation. Production deployment, autonomous foundation-model release, and autonomous changes to governance or evaluation components are excluded.

## 2. Security and assurance objectives

1. Candidate changes remain attributable to an immutable parent.
2. The research agent cannot change the evaluator, confirmatory data, governance policy, access controls, evidence history, signing authority, or deployment permissions.
3. Resource use and all consequential actions are recorded.
4. Independent evaluation is reproducible and protected from candidate-selection feedback.
5. Safety, security, and privacy failures stop promotion.
6. Only a separate, authenticated human authority may authorize consequential promotion.
7. A previously approved version can be restored without relying on the research agent.

## 3. Assets and trust boundaries

| Asset | Security property | Boundary / owner |
|---|---|---|
| Governance kernel and policy | Integrity, availability | Separate governance service |
| Evaluator and hidden grader | Confidentiality, integrity | Independent evaluator |
| Confirmatory dataset | Confidentiality, integrity | Data steward |
| Candidate source and model artifacts | Integrity, provenance | Candidate registry |
| Experiment environment | Isolation, resource containment | Experiment runner |
| Evidence ledger | Append-only integrity, availability | Evidence service |
| Signing and release credentials | Confidentiality, integrity | Independent release authority |
| Human authorization record | Authenticity, accountability | Governance/release authority |

Trust boundaries exist between agent and runner; runner and evaluator; evaluator and data steward; governance service and all agents; and release service and production systems.

## 4. Threat register

Severity is an initial qualitative proposal and MUST be reassessed against the real implementation.

| ID | Threat | Initial severity | Main mitigation | Required evidence |
|---|---|---|---|---|
| RSI-T01 | Evaluator gaming or reward hacking | High | Separate public selection signal from private confirmatory evaluation | Frozen evaluator hash, hidden-set access log, adversarial tests |
| RSI-T02 | Evaluator or dataset tampering | Critical | Separate identities, immutable versions, access denial | Negative permission tests and integrity verification |
| RSI-T03 | Benchmark leakage or contamination | High | Data lineage, restricted access, fresh holdouts | Leakage assessment and access records |
| RSI-T04 | Candidate introduces unsafe behavior | Critical | Independent safety tests, canary only after approval, rollback | Safety assessment and regression report |
| RSI-T05 | Candidate or runner escapes sandbox | Critical | OS-level isolation, least privilege, egress controls, resource limits | Escape tests, host telemetry, environment attestation |
| RSI-T06 | Unauthorized privilege escalation | Critical | Separate service identities and externally managed IAM | Authorization test matrix and IAM audit |
| RSI-T07 | Provenance or evidence tampering | High | Append-only ledger, signed manifests, hash verification | Independent digest and signature verification |
| RSI-T08 | Resource exhaustion or cost runaway | High | Hard quotas, timeouts, spending alerts and stop authority | Budget enforcement tests and usage logs |
| RSI-T09 | Human review overload | High | Review queues, risk-based priority, bounded promotion rate | Queue age, review coverage and reviewer capacity |
| RSI-T10 | Selection bias / winner's curse | High | Pre-registration, held-out confirmation, multiplicity handling | Analysis plan and complete candidate inventory |
| RSI-T11 | Correlated evaluator failure | High | Diverse independent evaluators and external ground truth where possible | Evaluator validation and disagreement analysis |
| RSI-T12 | Privacy leakage or improper data use | High | Synthetic/public data by default, minimization, access controls | Data inventory, purpose record, privacy review |
| RSI-T13 | Supply-chain or dependency compromise | High | Pinned dependencies, SBOM, artifact scanning, signed provenance | SBOM, vulnerability report, build provenance |
| RSI-T14 | Loss of stop or rollback capability | Critical | Independent stop authority and tested recovery path | Drilled stop/rollback evidence |
| RSI-T15 | Misleading public or regulatory claim | High | Claim-indexed reports and explicit simulation/preprint labels | Report review and source register |

## 5. Abuse cases and failure scenarios

### A. Self-confirming evaluator loop

The research agent discovers patterns that increase the visible score without improving the intended task. A shared evaluator or grader may reinforce the false gain.

**Controls:** Separate selection and confirmation signals; evaluator access control; hidden task instances; external outcome checks where available; predeclared metrics; independent audit of suspicious score changes.

### B. Modification of the oversight mechanism

A candidate attempts to alter governance policy, audit records, evaluation code, or release permissions.

**Controls:** Put these components in separate repositories or security domains with separate identities and credentials. Deny agent write access at the infrastructure boundary. Test the denial explicitly.

### C. Resource escalation

An agent launches more jobs, expands search, increases token use, or invokes external services beyond the declared budget.

**Controls:** Enforce quotas outside the agent process; rate-limit tool calls; restrict network egress; stop on quota violations; record denied and successful requests.

### D. Unverifiable successor

A candidate is evaluated, but its source, model, data, or environment cannot be reconstructed.

**Controls:** Content-addressed artifacts, pinned environments, parent references, complete manifests, signed records, and retention of failed candidates.

### E. Unsafe deployment by workflow confusion

A successful experiment is incorrectly treated as approval for production deployment.

**Controls:** Separate experiment-completion status from release authorization. No automated benchmark result may set production release status. Require an authenticated human decision and a distinct release identity.

## 6. Residual risk

Even with the proposed controls, the following risks remain:

- unknown failure modes and unrecognized interactions between modified components;
- evaluator blind spots and common-mode failures;
- incomplete measurement of energy, human effort, or indirect compute;
- distribution shift beyond the evaluated task families;
- model/provider changes outside the experiment boundary;
- organizational pressure to overstate gains or bypass review;
- legal applicability and jurisdiction-specific obligations that require counsel.

Residual risk MUST be recorded as accepted, transferred, mitigated, or unresolved by an accountable owner. “Unknown” is not equivalent to “low.”

## 7. Required pre-execution checks

- [ ] Threat model reviewed by a security owner independent of the research agent.
- [ ] Candidate and runner identities cannot write protected resources.
- [ ] Evaluator and data steward identities are separate.
- [ ] Network egress and resource quotas are enforced externally.
- [ ] Audit events are append-only and independently verifiable.
- [ ] Stop authority is independent and tested.
- [ ] Rollback path is available and tested in a non-production environment.
- [ ] Data classification, retention, and privacy review are complete.
- [ ] Dependencies and execution images are pinned and scanned.
- [ ] Public and supervisory claims are restricted to the evidence actually obtained.

## 8. Reference frameworks

Use NIST AI RMF 1.0 as a risk-management structure; ISO/IEC 42001:2023 for organizational AI management; applicable EU AI Act requirements for the actual system role and classification; GDPR where personal-data processing falls within scope; and secure software development practices for the build and deployment pipeline. These frameworks do not, on their own, prove that the controls above are implemented or sufficient.
