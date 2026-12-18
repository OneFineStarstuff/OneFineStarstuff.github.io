# OSCAL Crosswalk Drift Review — 2026-12-18

<title>OSCAL Crosswalk Drift Review — 2026-12-18</title>

<abstract>
Review of the crosswalk control-set reduction between base commit 45afcd3220a37f50ae5bbaac61cdd3efa6b79f3c and PR head 90309c2b64d51e7040fd9bb82061b24159c03e0e. This is a technical change assessment, not legal applicability advice, a control-effectiveness test, or approval to waive the required OSCAL drift gate.
</abstract>

<content>

# OSCAL crosswalk control-set drift review

## Decision summary

The comparison finds 17 removed control IDs across 17 regimes. The change is a deliberate narrowing of the YAML from an 18-regime, placeholder-heavy catalog to three explicitly scoped demonstration entries; it is **not evidence that the removed laws, standards, or obligations were repealed or are inapplicable**. The new crosswalk states that omitted mappings assert no coverage, distinguishes it from the 18-regime reference inventory, and marks the remaining entries as advisory/demonstration-only.

This is a defensible correction to over-broad or unsupported mappings, but it is still breaking crosswalk drift. Keep `oscal-diff` and `release-gate` blocked until the accountable maintainers review the list and the repository's required approval process records an explicit decision. Do not add `--allow`, apply `oscal-drift-approved`, or treat this document as that approval.

## Exact control removals

| Regime | Removed ID | Review disposition |
| --- | --- | --- |
| ANSM | `ANSM-01` | Mapping removed; validate any future health/medical-device use case against authoritative, in-scope sources before reintroducing. |
| Basel III/IV | `BASEL-01` | Mapping removed; prudential scope and entity applicability need owner/legal review. |
| DORA | `DORA-02` | One prior placeholder removed; `DORA-01` remains as an advisory incident-reporting workflow hypothesis. Neither is a compliance finding. |
| EU AI Act | `EUAI-02` | Prior deferral-tracking mapping removed; `EUAI-01` remains a documentation-planning hypothesis. Use provision-specific applicability/effective dates and reviewed legal source text. |
| FCA/SMCR | `FCA-01` | Mapping removed; jurisdiction, regulated-entity status and applicable rules need review. |
| FCRA/ECOA | `FCRA-01` | Mapping removed; retain no claim of fair-lending or adverse-action coverage without an approved control/evidence mapping. |
| Galactic Treaty Framework | `GTF-01` | Fictional scenario mapping removed; keep fictional instruments out of legal-regime coverage and compliance percentages. |
| GDPR | `GDPR-01` | Mapping removed; assess controller/processor role, purpose, lawful basis and relevant provisions before mapping. |
| HKMA Fintech 2030 AI2 | `HKMA-01` | Mapping removed; confirm whether this is an authoritative source and relevant supervisory expectation before reintroducing. |
| ICGC/GASO | `ICGC-01` | Fictional/internal scenario mapping removed; never classify as a law or regulator requirement. |
| ISO/IEC 42001 AIMS | `ISO-01` | Mapping removed; map only to an adopted, licensed authoritative edition and reviewed clause interpretation. |
| MAS/HKMA FEAT | `FEAT-01` | Mapping removed; confirm jurisdiction, current source/version and use-case fit before mapping. |
| NIS2 | `NIS2-01` | Mapping removed; determine entity/sector/member-state scope and transposition before mapping. |
| NIST AI RMF | `NIST-01` | Mapping removed; framework remains a voluntary reference, not law; future mapping must identify version, function/category and evidence. |
| SEC Rule 17a-4 | `SEC-01` | Mapping removed; assess covered records, entity, retention and current rule text before any retention claim. |
| SR 11-7 | `SR11-7-01` | Legacy mapping removed; do not present as current where superseded. Preserve only as a historical reference if needed. |
| SR 26-2 | `SR26-2-01` | Mapping removed; reintroduce only after verifying current authoritative text, applicability and exact control objective. |

`EUAI-01`, `DORA-01`, and fictional `IAGA-01` remain in the candidate crosswalk. The broad reference inventory is a separate artifact; its entries are not converted into crosswalk coverage by their presence there.

## Technical interpretation and risks

- The comparison is set-based on regime names and control IDs. It does not compare source citations, titles, policy behavior, evidence, or legal meaning.
- The old IDs were crosswalk-local identifiers, not OSCAL catalog control IDs that prove a requirement. Removing them removes assertions from this file, not underlying framework requirements.
- All real-regime candidates still require deployment-specific applicability, source citations, mapping rationale, accountable owner, review date, test procedure, evidence and limitations.
- The fictional `GTF-01` and ICGC/GASO entries are not legal controls; excluding them from legal coverage is correct. Any retained fictional item must stay visibly marked as simulation-only.
- The drift tool currently returns exit 2 for any set difference and does not read this review document or a signed approval record. The gate therefore remains an independent release control.

## Follow-up required before release

1. Cross-check the base/head snapshots against the repository's intended inventory and confirm the 17 IDs above with the crosswalk owner.
2. Decide whether this narrow authoring file is the canonical validation input or whether a separate versioned mapping ledger should preserve reviewed-but-unmapped obligations without asserting coverage.
3. Have the required maintainers approve the intentional scope reduction through the established review/quorum workflow; record the decision and evidence in the PR.
4. If accepted, make any gate change only through the approved process; then rerun the drift job and confirm it is tied to the current head SHA. If not accepted, restore only mappings whose source, applicability, control objective and evidence path have been reviewed.
5. Keep legal review separate from CI approval. A passing drift gate does not establish legal compliance, control operation, independent assurance, or regulator acceptance.

## Reproduction

The review compared the snapshots produced from `origin/main:compliance/crosswalk.yaml` and the PR-head `compliance/crosswalk.yaml` using `scripts/crosswalk_snapshot.mjs` and `scripts/oscal_diff.mjs`. Base and head both report catalog revision `1165`; the revision is unchanged while the control set changes. The invocation used `--allow` only to print the complete diagnostic inventory locally; it is not a gate approval and must not be used in the pull-request release workflow.

</content>
