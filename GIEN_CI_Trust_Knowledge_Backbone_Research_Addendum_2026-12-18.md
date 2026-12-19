<!-- markdownlint-disable MD013 MD033 MD041 -->
<title>
GIEN/Sentinel CI Trust and Knowledge Backbone — EU AI Act and DORA Research Addendum (2026-12-18)
</title>

<abstract>
A current-date correction and prioritized implementation plan for the fictional GIEN/Sentinel CI trust and knowledge backbones. It uses authoritative EUR-Lex legislation only for EU regulatory propositions, incorporates Regulation (EU) 2026/1744's amendments to the AI Act, and corrects the stale pre-amendment dates in the earlier WP-137 plan. All GIEN architecture, control mappings, example evidence, schedules, and acceptance metrics are fictional proposals or simulated placeholders; no real organization is represented as compliant.
</abstract>

<content>

# Research and implementation plan

**Research date:** 2026-12-18  
**Window context:** daily evaluation window 2026-12-17 09:00 UTC–2026-12-18 09:00 UTC  
**Status:** research addendum; supersedes only the AI Act timing statements that conflict with the amended law in `GIEN_CI_Trust_Knowledge_Backbone_Compliance_Plan.md`. It does not represent an implementation or legal opinion.

## 1. Executive finding

The earlier backbone plan was drafted against the original AI Act schedule. It incorrectly states that the Annex III high-risk obligations became applicable on 2026-08-02 and that the Annex I high-risk obligations become applicable on 2027-08-02. EUR-Lex now records the AI Act as amended by Regulation (EU) 2026/1744. Under amended Article 113, the general high-risk requirements in Chapter III, Sections 1–3 apply from **2027-12-02** for Article 6(2)/Annex III systems and **2028-08-02** for Article 6(1)/Annex I systems. The Annex III/Annex I category and system-specific transition rules must be confirmed before scheduling evidence gates.

This postponement does not suspend DORA. Regulation (EU) 2022/2554 has applied since **2025-01-17** (Article 64), subject to its scope, proportionality, and specific provisions. Nor does it postpone the AI Act provisions whose own earlier dates apply. The 2026 amendment specifies that new prohibited-practice provisions in Article 5(1)(ba)/(bb), (1a), and (1b) apply from **2026-12-02**; amended Article 111(4) sets **2026-12-02** for certain providers of synthetic-content systems already on the market before 2026-08-02 to take steps to comply with Article 50(2). Existing AI Act duties with separate dates remain governed by their amended text and applicable scope.

The repository and fictitious dashboards provide no actual service telemetry or deployment evidence. Therefore the plan treats all GIEN results as demonstration fixtures until connected source records, access controls, validators, and independent verification exist.

## 2. Authority, source control, and legal timeline

Only EUR-Lex Official Journal / ELI sources below are used for legal propositions in this addendum. The AI Act ELI landing page identifies the consolidated text current on 2026-07-27. The amending regulation is read together with the base regulation; the amending regulation's text explicitly replaces Article 113(c) and adds Article 113(d).

| Date | Legal event / applicability | Status as of 2026-12-18 | EUR-Lex source |
| --- | --- | --- | --- |
| 2024-08-01 | Regulation (EU) 2024/1689 enters into force (Article 113) | Passed | [AI Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj) |
| 2025-01-17 | DORA applies (Regulation (EU) 2022/2554, Article 64) | In application; assess entity scope and proportionality | [DORA](https://eur-lex.europa.eu/eli/reg/2022/2554/oj) |
| 2025-02-02 | AI Act Chapters I and II apply, with amended Article 113 exceptions | Passed; review each provision's applicability | [AI Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj), [amendment](https://eur-lex.europa.eu/eli/reg/2026/1744/oj) |
| 2025-08-02 | General-purpose AI model provisions with their own application date | Passed; determine model/provider scope and transitional treatment from operative text | Same sources |
| 2026-08-02 | General application date stated in Article 113 for provisions not otherwise phased | Passed; do not infer that every Chapter III high-risk obligation applied on this date | Same sources |
| 2026-12-02 | New Article 5(1)(ba)/(bb), (1a), (1b) application date; Article 50(2) transition for covered pre-2026-08-02 systems under Article 111(4) | Passed 16 days before this research date | [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj) |
| 2027-12-02 | Chapter III Sections 1–3 for Article 6(2)/Annex III high-risk systems | 349 days after research date; preparation must respect system-specific scope | Same sources |
| 2028-08-02 | Chapter III Sections 1–3 for Article 6(1)/Annex I high-risk systems | Future application date | Same sources |
| 2030-08-02 | Article 111(2) special steps for high-risk systems intended for use by public authorities, subject to that provision's terms | Future transitional date; not a general delay for all systems | Same sources |

**Reading rule:** Article dates are not a substitute for classifying an actual system, identifying its operator role, applying the text's exceptions/transitional provisions, and checking amendments and national law. Do not describe Article 9–15/17 provider requirements as generally “live” for every high-risk system in December 2026. Do not use the earlier 2026/2027 deadlines from the superseded plan.

### DORA provisions to index now

DORA applies from 2025-01-17. Subject to scope and applicable delegated/implementing measures, the backbone should map:

- Articles 5–16: management-body accountability, ICT risk-management framework, protection/prevention, detection, response/recovery, backup, learning, and communication.
- Articles 17–23: ICT-related incident management, classification, reporting, and competent-authority channels.
- Articles 24–27: digital operational-resilience testing. Article 26 TLPT requirements apply to financial entities identified under its criteria; do not turn that targeted obligation into a universal annual TLPT rule.
- Articles 28–30: ICT third-party risk and contractual arrangements, register of information, and critical-provider oversight context.

The system should also follow actual adopted technical standards and competent-authority procedures where applicable; an article-only crosswalk does not itself satisfy these duties.

## 3. Corrected current-state assessment

The source plan's claimed green operational state (for example, reconciliations, sealed evidence, signed roots, verified quorum, or live alerts) is not independently established by the repository. The daily file for 2026-12-18 is explicitly a simulation: no live GIEN data source, WORM store, trusted timestamp, PQC signer, proof verifier, production cluster, or regulator recipient is connected. Treat every GIEN metric/status as fictional simulated placeholder data; treat current GitHub check results as actual check-provider observations for the exact PR head only.

The existing code/security documentation itself states that the current local logger uses a canonical SHA-384 batch digest and demo HMAC-SHA512 tag marked `SIMULATED_NOT_PQC`; it does not create a Merkle tree, provision S3 Object Lock, or produce FIPS PQC signatures. Preserve that implementation boundary in all dossiers. A checksum is not a signature, WORM receipt, or proof of source truth.

## 4. Target architecture and evidence contract

### CI trust backbone

1. **Source and dependency identity:** bind repository, branch, commit, lockfile, SBOM, package manager, scanner/tool version, scan time, and machine-readable findings to one immutable PR/build identity.
2. **Integrity gate:** validate artifact provenance and cryptographic evidence only with pinned, independently verifiable implementation outputs and managed keys. Missing signer metadata, invalid signature, stale evidence, or unknown verifier result fails closed.
3. **Obligation gate:** require a versioned obligation record only when the relevant law applies to the identified system/role. Each record stores source URL/ELI, regulation version, article/paragraph, applicability rationale/reviewer, mapped control, test procedure, evidence pointer/status, owner, exception/expiry, and limitations.
4. **Policy gate:** execute pinned OPA/Rego bundles on validated inputs; record bundle digest, decision, input digest, tool version, and result. Unknown policy state is not a pass.
5. **Deployment gate:** bind reviewed source to built artifact/image digest, build provenance, policy decisions, approvals, environment, GitOps reconciliation, and runtime state. CI success alone does not prove runtime posture.
6. **Exception gate:** allow only named, scoped, time-bounded, risk-approved exceptions with an accountable owner; retain original findings and prevent an expired exception from silently passing.
7. **Third-party dependency gate:** keep the DORA register of information distinct from a software SBOM. Record ICT service arrangements, providers, critical/important function linkage, locations/subcontracting and contractual review metadata as applicable; a dependency manifest is not itself the DORA RoI.

### Knowledge backbone

Build a read-only obligation/evidence index over versioned source citations and retained records. Query output must preserve source version, scope, date, provenance, last validation, reviewer, exceptions, and missing evidence. Keep separate namespaces for (a) authoritative real law, (b) internal engineering controls, and (c) fictional GIEN / CFE-1.0 / Protocol SGR-028 scenario records. Exclude namespace (c) from real legal-compliance percentages and external claims.

### Shared evidence status vocabulary

Use **DEMONSTRATION DATA**, **CONNECTED / OBSERVED**, **VERIFIED**, **INDEPENDENTLY ASSURED**, and **REGULATOR ACCEPTED / APPROVED** only under evidence thresholds. A file committed to Git, mapped article, successful build, produced proof, signature-shaped string, or green dashboard tile cannot be promoted to a stronger status without the specified evidence.

## 5. Prioritized implementation and compliance plan

The roadmap prioritizes currently applicable DORA work and AI Act deadlines using the amended timeline. The work packages are proposed sequencing, not statements of legal deadlines beyond the cited regulation.

| Priority | Target | Implementation lever | Acceptance evidence (future; not presently met) |
| --- | --- | --- | --- |
| P0 — now | DORA operational evidence and current security results | Restore Debricked integration; rerun dependency scan on exact PR head; inventory entities/providers and scope; map DORA Articles 5–30; align event classification/reporting to adopted applicable templates; capture resilience-test and contract/RoI evidence. | Scan has current commit/lockfile identity and result; owner review; versioned control crosswalk; sampled RoI entries trace to approved source arrangements; incident classification drill records actual test inputs/outcomes. |
| P0 — now | AI Act provisions already applicable by their own dates | Determine affected system/provider/deployer roles and separately verify prohibited-practice provisions and covered Article 50(2) transitional obligations; create evidence owner and review dates. | Signed applicability assessment against consolidated/amending EUR-Lex texts; evidence package references actual system versions and dates; legal reviewer documents exclusions/transition analysis. |
| P1 — before 2027-12-02 | Article 6(2)/Annex III high-risk implementation | Prepare Article 9–15/17 and deployer evidence gates, logging, transparency, human oversight, robustness/cybersecurity, QMS, post-market monitoring, incident paths, FRIA where required, and database duties where relevant; gate only in-scope systems. | Staged tests demonstrate required evidence and system classification; fail-closed tests for missing/expired evidence; reviewer-approved mapping; system-specific transition handling. |
| P2 — before 2028-08-02 | Article 6(1)/Annex I high-risk implementation | Build a product/sector mapping and conformity evidence path with applicable Union harmonisation legislation and applicable AI Act obligations; distinguish sectoral assessment and any equivalence or delegated limits only where authorized by law. | Product/system classification record; traceable conformity assessment route and artifacts; legal sign-off on scope; no unsupported blanket harmonisation claims. |
| P3 — continuous | DORA ICT third-party governance and concentration risk | Index ICT dependencies, agreements, service/function criticality, subcontractors, access/audit/exit arrangements, and concentration assessment; preserve required register fields and reporting cadence. | Reconciled record set with accountable owners; exception/termination/exit evidence; regulator-ready export checked against current rules. |
| P4 — continuous | PQC, proof, hardware, immutable audit evidence | Establish cryptographic inventory, migration policy, key custody, actual standard algorithm implementation, independent verifier, trusted time, attestation source, and storage immutability proof. | Positive and negative verification tests against known input/output; key lifecycle records; independent reviewer; no Falcon-as-FIPS or ML-KEM-as-signature claims. |
| P5 — continuous | Knowledge index and assurance | Index legal source → applicability → control → test → evidence → reviewer → finding; version the source snapshots and index builds. | Query returns complete scope-bounded artifacts plus gaps; reproducible index; audit trail for changes; fictional namespace excluded from legal coverage totals. |

**Calendar controls:** re-check EUR-Lex amendments before each gate release and at least at scheduled governance review. The dates above reflect the EUR-Lex texts fetched for this addendum on 2026-12-18; a subsequent legal amendment changes the plan only after source verification and an authorized change record.

## 6. Obligation-to-backbone matrix

| Obligation family | CI trust input / gate | Knowledge backbone record | Important limit |
| --- | --- | --- | --- |
| AI Act scope and classification | System inventory, intended purpose, provider/deployer roles, Article 6 route, applicable/transitional dates | Classification decision, source/version, rationale, reviewer, affected system version | Do not classify based only on a synthetic GIEN risk score |
| AI Act high-risk management and lifecycle evidence | Risk/data/technical docs/logging/transparency/human oversight/robustness/QMS evidence where applicable | Article-indexed artifacts, monitoring and incident linkage, exceptions | High-risk timing differs for Annex III vs Annex I after amendment |
| DORA ICT risk management | Approved framework/control/test versions; dependency and system references | Articles 5–16 crosswalk, assessment, remediation, accountable owner | Entity scope and proportionality still require assessment |
| DORA incidents | Event provenance, clock, classification inputs, decision, reviewer, report receipt where applicable | Articles 17–23 timeline and immutable incident record | Do not substitute internal alert severity for statutory classification |
| DORA resilience tests / TLPT | Approved scope, tester authorization, test rules, safe environment, result | Articles 24–27 schedule, findings, remediation, retest | TLPT is limited to entities meeting Article 26 criteria |
| DORA third-party | Third-party contract identity, function, approval, review, service metadata | Articles 28–30 risk/register/export record | SBOM != DORA register of information |
| GDPR / NIS2 relation | Data flow/access policy; applicability and legal review | Separate source IDs, scope/Member State and overlap determination | DORA's lex-specialis relationship does not mean NIS2 can be ignored universally |
| Fictional treaties / invariants | Keep disabled from legal release gates unless a scenario-test pipeline is explicitly selected | Separate fictional namespace, fixture status, simulation schema | Never count as law, treaty, external mandate, or accepted supervisory evidence |

## 7. Current repository / PR quality record

**Refreshed snapshot (2026-12-19 15:12 UTC):** repository `OneFineStarstuff/OneFineStarstuff.github.io`, PR #319, head `b6eded97e1b4eabc9955a6d20345268ed5daa71a` (matches the checked-out branch), remains **BLOCKED**. The internal `release-gate`, `oscal-diff`, `run-lint`, build, determinism, crosswalk, e2e, CodeQL, governance validation, and selected ecosystem checks now report success. Current provider blockers/action-needed checks are Netlify `Redirect rules`, `Header rules`, `Pages changed`, and `deploy/netlify` (failure); `DeepSource: JavaScript` (failure); `guardrails/scan` (failure: plan limit reached); and Debricked `Vulnerability analysis` plus Codacy `Static Code Analysis` (`ACTION_REQUIRED`). DeepSource’s linked JavaScript report returned a 404 in this inspection session; run `00d79c56-5360-4d49-bf80-33e20848e957` reported “Blocking issues or failing metrics found,” but individual findings could not be verified. DeepSource Python and Shell passed. This is a time-bound snapshot; re-query after each commit and do not treat unavailable finding details as a pass.

The `next-app` post-update local audit previously reported zero vulnerabilities; that result is not a provider scan of current PR head `b6eded97e1b4eabc9955a6d20345268ed5daa71a`. Debricked is currently `ACTION_REQUIRED`; its finding report was not available in the check summary. Treat scanner coverage as unresolved until a completed provider report is tied to the current SHA.

## 8. Risks and controls

| Risk | Control |
| --- | --- |
| Reusing the superseded AI Act dates | Pin both base and amendment EUR-Lex sources; automate a quarterly date review; require legal review of material change. |
| Applying a rule to the wrong system or role | Require a recorded scope/classification rationale; keep obligation index conditional on applicable roles/dates. |
| Misrepresenting simulated fixtures as live or verified | Enforce evidence status labels in source schema and export validation; no signature/root values without verifier records. |
| Confusing software inventory with DORA third-party records | Maintain separate schemas and reconciliation controls for SBOM and register of information. |
| Debricked outage represented as “no vulnerabilities” | Model `ACTION_REQUIRED`/unknown distinctly from clean scan; notify org administrator; rerun on current head. |
| Overstating cryptographic assurance | Separate KEM from signatures; distinguish generated proof from verified proof; retain actual verifier, key, timestamp, and storage evidence. |
| Treating DORA TLPT as universal | Gate TLPT obligations through Article 26 applicability and authority identification criteria. |

## 9. Verification checklist for this addendum

- [x] EUR-Lex base AI Act and Regulation (EU) 2026/1744 fetched; the latter's Article 1 amendments to Article 113 and Article 111 were reviewed.
- [x] EUR-Lex DORA text fetched; Article 64 and the scope of Chapters II–V identified.
- [x] AI Act high-risk dates corrected to 2027-12-02 (Article 6(2)/Annex III) and 2028-08-02 (Article 6(1)/Annex I).
- [x] DORA TLPT phrasing qualified by Article 26 eligibility rather than framed as universal.
- [x] Research/design claims labeled as proposals; no real deployment or compliance result asserted.
- [ ] Per-system applicability and legal review: outstanding for any real use.
- [ ] Production source evidence, connected scanners, signatures, WORM, proof verification, attestations, and regulator receipts: not supplied / not verified.

## 10. Authoritative EU sources

- [Regulation (EU) 2024/1689, Artificial Intelligence Act (EUR-Lex ELI)](https://eur-lex.europa.eu/eli/reg/2024/1689/oj).
- [Regulation (EU) 2026/1744, Digital Omnibus on AI (EUR-Lex ELI)](https://eur-lex.europa.eu/eli/reg/2026/1744/oj).
- [Regulation (EU) 2022/2554, DORA (EUR-Lex ELI)](https://eur-lex.europa.eu/eli/reg/2022/2554/oj).
- [Regulation (EU) 2016/679, GDPR (EUR-Lex ELI)](https://eur-lex.europa.eu/eli/reg/2016/679/oj).
- [Directive (EU) 2022/2555, NIS2 (EUR-Lex ELI)](https://eur-lex.europa.eu/eli/dir/2022/2555/oj).

No non-EU source is relied on for the legal timeline or obligation statements above. This plan is an engineering research aid, not legal advice or a claim that any real system is compliant.

</content>
