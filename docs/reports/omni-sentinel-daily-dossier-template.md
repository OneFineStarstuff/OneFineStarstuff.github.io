# Daily Supervisory Dossier Template

<title>Navigating the Landscape of AI Safety and Global Governance — Daily Supervisory Dossier Template</title>

<abstract>
Template for human review, not a certification, legal conclusion, scheduled report, or evidence of an operational system. GIEN, Omni-Sentinel, Sentinel v2.4, their indices, treaties, GIEN-ZTAI-02, SGR-028 and CFE-1.0 are fictional. Any populated simulated data must be labeled SIMULATED at the field level; absent evidence is UNKNOWN, not zero, PASS, or compliance.
</abstract>

<content>

## Document control and audience

- Report ID/version: `[PLACEHOLDER]`; preparer, reviewer, accountable executive: `[PLACEHOLDER]`; review and approval time: `[PLACEHOLDER]`.
- Scope: organization, services, regions, roles and exclusions: `[PLACEHOLDER]`.
- As-of instant: `[PLACEHOLDER UTC]`; latest completed window is `[09:00 UTC on the prior date, 09:00 UTC on the report date)`. If generated before 09:00 UTC, use the preceding completed cutoff. Record collection time separately from event time and indicate late-arrival watermark and amendment history.
- Classification, retention, legal hold, manifest ID, source inventory and evidence access: `[PLACEHOLDER]`. Delivery, digital signatures, WORM retention and regulatory acceptance are unverified until supported by independent evidence.

**Board/executive brief:** decisions and rationale; risk appetite exceptions; material changes, residual risk, owner and due date. **Regulator annex:** scope, legal applicability, control/requirement/evidence mapping, independent testing and material gaps.
**Engineering appendix:** detailed telemetry, trust boundaries, runbooks, provenance, change sets, tests and reproducible evidence references. All layers reference the same immutable evidence identifiers.

## Field-level evidence contract

For every assertion record: `subject`, `period`, `status` (`UNKNOWN`, `PASS`, `FAIL`, `WARN`, or `NOT_APPLICABLE`), `data_class` (`SIMULATED`, `OBSERVED`, or `UNKNOWN`), `source`, `collection_time_utc`, `scope`, `coverage`, `formula_version`, `unit`, `uncertainty`, `evidence_id`, `evidence_digest`, `reviewer`, and `limitations`.
An observed status requires verified evidence, not a self-reported boolean. A simulation cannot substantiate a real-world control outcome. For an undefined quantity, use null/UNKNOWN, never numeric zero.

The local operational checker performs field checks only. Its signature, Object Lock and attestation inputs are assertions, not independently verified evidence; complete assertions yield WARN, not PASS. G-SRI requires a `signature_verified: true` assertion: `signed: true` alone is insufficient.
The checker exits zero for WARN, so it must not be used as a production promotion or assurance gate. Independently verify signatures and trusted keys, storage retention and hardware quotes before drawing operational conclusions.

## Executive decisions and material incidents

| Decision / issue | State | Impact and scope | Responsible owner | Action and deadline | Evidence ID |
| --- | --- | --- | --- | --- | --- |
| `[PLACEHOLDER]` | UNKNOWN | `[PLACEHOLDER]` | `[PLACEHOLDER]` | `[PLACEHOLDER]` | `[PLACEHOLDER]` |

Record reportable incident awareness, major classification, notification, recovery and submission timestamps independently. The daily batch is not a substitute for time-critical incident reporting. Document decisions not to report and applicable weekend/holiday exceptions after legal review.

## Fictional risk telemetry and scenario analysis

| Fictional index | Value, unit, interval | Data class | Baseline / definition | Coverage / uncertainty | Trend and mitigation | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| S_sys, G-SRI, C-SRI, CGR-I, CCR-I | UNKNOWN | UNKNOWN | `[PLACEHOLDER]` | UNKNOWN | UNKNOWN | UNKNOWN |
| G-SRI-VII, A-SRI, P-SRI | UNKNOWN | UNKNOWN | `[PLACEHOLDER]` | UNKNOWN | UNKNOWN | UNKNOWN |
| p(doom), p(doom)_kernel | UNKNOWN | UNKNOWN | fictional scenario, not a calibrated real-world probability | UNKNOWN | UNKNOWN | UNKNOWN |
| Δ_drift, Δ_OSCAL and OSCAL diffs | UNKNOWN | UNKNOWN | model, baseline and units not provided | UNKNOWN | UNKNOWN | UNKNOWN |

When data exists, expand to one row per index with independently approved formula/version, source, event window, sample coverage and confidence. Do not compare different G-SRI definitions or infer missing trend. Visualization must show gaps and unit scales, cite source/period/coverage and offer an accessible table; do not rely on color alone.

## Operational assurance matrix

All entries below default to **UNKNOWN**, not PASS. Add observed or simulated evidence as separate records.

| Area | Required evidence and traceability |
| --- | --- |
| Fictional GIEN domains 01–10 | List each domain, owner, assessment period, control result and exception; don't infer other domains from one aggregate. |
| Fictional GIEN-ZTAI-02 | Vulnerability identifier, affected assets, severity, patch and verification references, residual risk and owner. |
| StaR-MoE | Routing concentration, starvation, utilization, latency, stability, baselines and degraded behavior; simulated where applicable. |
| zkML, zk-SNARK, STARK, SnarkPack | Proof statement and scope, circuit/verifier key version, trust assumptions, soundness configuration, success/failure, latency, liveness and fairness-evaluation limitations. Proof verification does not establish fairness or general compliance. |
| Ledger | Canonical manifest and Merkle DAG, independent signature verification, algorithm and key IDs, object version, actual S3 Object Lock mode/retain-until/legal-hold, delivery lag, restore test and exceptions. |
| Hardware | TEE/RTEE/TPM/vTPM inventory coverage; nonce-bound quote, signer chain, PCR comparison against versioned policy, TCB/SVN, expiry, revocation and workload identity; distinguish missing from mismatch. |
| Kubernetes/GitOps | Cluster inventory, observed deployment digests, admission decisions, policy exceptions, image provenance, drift, recovery and change approvals. |
| Fictional ASA and digital twin panels 13–15 | Drift inputs, privileges, containment actions, authorization, scenario/replay seed, target and measured outcomes, and human review. Never equate a simulation with a production safety guarantee. |
| OSCAL and OPA | Exact schema and policy-bundle versions, SSP and assessment-results validation logs, inventory completeness, semantic crosswalk review, diff and approved exception. Validation is not control effectiveness. |
| Fictional CFE-1.0 and SGR-028 | Exact invariant, implementation and model assumptions, test/verification procedure, results, unresolved counterexamples and limitations; not a real legal obligation. |
| RAG and knowledge | Source approval/rights, ACL-filtered retrieval, provenance, citation, freshness, injection/poisoning tests, deletion propagation, data quality, abstention and red-team review. |
| CI/repository/deployment | Collection scope and timestamps; commits, PRs, workflow/job conclusions and deployment records with URLs, distinguishing selected checks from complete coverage and CI from deployed runtime. |
| Monitoring | Schedule, actual runtime, source freshness, alert delivery/acknowledgment, repeat suppression, ownership and remediation evidence. Link to task register and distinguish proposed from deployed. |

## Real-world regulatory traceability — review required

| Requirement and legal applicability | Internal control / owner | Evidence ID and period | Test and independent reviewer | Exception / next action | Status |
| --- | --- | --- | --- | --- | --- |
| EU AI Act: role, risk category, relevant articles and applicable dates | `[PLACEHOLDER]` | UNKNOWN | `[PLACEHOLDER]` | `[PLACEHOLDER]` | UNKNOWN |
| DORA: entity scope and relevant ICT, incident, testing and third-party provisions | `[PLACEHOLDER]` | UNKNOWN | `[PLACEHOLDER]` | `[PLACEHOLDER]` | UNKNOWN |
| GDPR and NIS2: processing/scope, national transposition, overlap and roles | `[PLACEHOLDER]` | UNKNOWN | `[PLACEHOLDER]` | `[PLACEHOLDER]` | UNKNOWN |
| Other applicable laws / standards, explicitly identified | `[PLACEHOLDER]` | UNKNOWN | `[PLACEHOLDER]` | `[PLACEHOLDER]` | UNKNOWN |

Do not place fictional treaties, indices, or control IDs in the legal-requirement column. A mapping is indicative, not equivalence, endorsement, or compliance. Retain legal interpretation, version and effective date; separately distinguish laws, guidance, standards and regulator names.

## Example record — SIMULATED PLACEHOLDER, not a real measurement

```json
{
  "schema_version": "example-1",
  "label": "SIMULATED PLACEHOLDER — NOT OBSERVED",
  "subject": "FICTIONAL G-SRI",
  "period": {
    "start_inclusive_utc": "2026-12-03T09:00:00Z",
    "end_exclusive_utc": "2026-12-04T09:00:00Z"
  },
  "status": "UNKNOWN",
  "data_class": "SIMULATED",
  "source": null,
  "collection_time_utc": null,
  "scope": "Synthetic example only; no production tenant, workload, or observation.",
  "coverage": null,
  "formula_version": null,
  "index": "FICTIONAL G-SRI",
  "value": null,
  "unit": null,
  "uncertainty": null,
  "evidence_id": "EXAMPLE-ONLY-NOT-EVIDENCE",
  "evidence_digest": null,
  "reviewer": null,
  "limitations": "No measured value or actual source supplied; this record is a schema example only and supports no operational conclusion."
}
```

## Packaging and retention

Maintain versioned structured records and a human-readable summary generated from the same reviewed data. An approved manifest should identify files, schema versions, hashes, signer, independent verifier results, retention class and storage reference; custody and retrieval controls require real independent validation.
A hash or signature is not itself WORM. Maintain amendments, access logs, legal holds, encryption/key rotation and tested retrieval; retention duration must be determined by applicable law and the records owner, not invented here. PDF/Word can aid review but should not replace structured records or evidence.

</content>
