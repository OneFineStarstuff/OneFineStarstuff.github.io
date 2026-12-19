# Jurisdictional applicability and crosswalk governance

**Reviewed:** 2026-12-13  
**Purpose:** A versioned research and evidence workflow, not an autonomous regulatory router or legal opinion.

A jurisdiction profile can help organize requirements and evidence only after an accountable reviewer identifies the covered entity, AI system, operator role, product, activity, location, applicable source version and effective date. A location flag or a policy bundle does not determine legal scope by itself. The GIEN/SCP examples are demonstration data; they do not show that a regulator has approved a profile or that any policy is connected to a production system.

## Selected source and timing checks

| Instrument | Primary source | Current crosswalk treatment |
|---|---|---|
| EU AI Act | [Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/oj), as amended by [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj) | General application is not a universal deadline for every obligation. Under amended Article 113, Chapter III, Sections 1–3 apply from 2027-12-02 to Article 6(2)/Annex III systems and 2028-08-02 to Article 6(1)/Annex I systems. Other provisions, including amended Article 5 points, have separate dates. Determine classification and actor before creating a deadline. |
| DORA | [Regulation (EU) 2022/2554](https://eur-lex.europa.eu/eli/reg/2022/2554/oj); [Delegated Regulation (EU) 2025/301](https://eur-lex.europa.eu/eli/reg_del/2025/301/oj) | DORA is a directly applicable regulation for covered financial entities, subject to scope and exclusions. Major-incident reporting follows the DORA classification and current reporting instruments; the 2025/301 time limits have conditions, exceptions and calendar rules. DORA is a sector-specific Union act for covered financial entities in the NIS2 context (NIS2 Article 4). |
| NIS2 | [Directive (EU) 2022/2555](https://eur-lex.europa.eu/eli/dir/2022/2555/oj) | Check the Member State’s transposition, sector, entity-size/scope tests, competent authority and national measures. Do not treat the Directive’s reporting schedule as automatically applicable to a financial entity covered by DORA. |
| GDPR | [Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj) | Separately determine controller/processor roles, purpose, lawful basis, special-category conditions, rights, transfers and any Member State rules. Security features or privacy-enhancing technologies do not alone establish compliance. |
| NIST AI RMF | [NIST AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf); [NIST AI 600-1](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf) | Voluntary framework and profile; maintain the exact version and do not label a crosswalk statutory or certified. |
| Federal Reserve model-risk guidance | [SR 26-2](https://www.federalreserve.gov/supervisionreg/srletters/SR2602.htm) | SR 26-2, issued 2026-04-17, supersedes SR 11-7 and SR 21-8. Apply only after confirming regulator and institution scope; SR 11-7 is historical, not the current Federal Reserve letter. |
| MAS / HKMA | [MAS regulatory guidelines](https://www.mas.gov.sg/regulation/guidelines); [HKMA circulars](https://www.hkma.gov.hk/eng/news-and-media/circulars/) | Keep MAS FEAT principles, MAS AI risk-management guidance and each HKMA circular as separate instruments with their own addressees, status and dates. Search summaries are not the authoritative source; confirm the instrument and phased dates from the official notice before setting a compliance deadline. “HKMA Fintech 2030 AI²” is not treated here as a verified legal instrument. |
| ANSM | [ANSM official site](https://ansm.sante.fr/) | For French medicinal-product promotion, identify the product, audience, medium, current Code de la santé publique provisions and any applicable visa PM procedure. An internal vote or policy rule cannot grant an ANSM visa. |

## Safe profile lifecycle

1. **Identify the rule:** record official source URL, exact source/version, retrieval date, article/section, jurisdiction and effective date. Separate binding law from supervisory guidance, standards, contracts and internal policies.
2. **Assess applicability:** document entity/system classification, provider/deployer/creditor/controller roles, activity, product category, exclusions, national implementation and assumptions. Assign an accountable legal/compliance owner and review due date.
3. **Map narrowly:** link the applicable provision to a control objective, implementation control, test, evidence artifact, result, owner and known limitation. An empty or unverified field is a gap, not a pass.
4. **Approve changes:** source-monitoring alerts may open a review task; they must not silently rewrite or activate a production policy. A human owner approves versioned changes after legal interpretation and regression testing.
5. **Route decisions:** runtime selection may choose among approved, versioned control bundles only after identity, entity, system, jurisdiction and rule applicability are established by trusted data. Missing, stale, ambiguous or conflicting scope fails closed for the affected release decision.
6. **Resolve conflicts:** do not assume that taking the “strictest global rule” automatically satisfies every jurisdiction. Preserve each applicable obligation, identify incompatibilities and sequencing, and obtain jurisdiction-specific legal review. A conservative technical default may reduce risk, but it cannot decide legal precedence.
7. **Record evidence honestly:** distinguish demonstration data, connected observations, verified procedure results, independent assurance and regulator acceptance. Never infer the latter two from a passing schema check, policy simulation or generated package.

## Fictional and internal namespaces

Interstellar AI Governance Accord, Galactic Treaty Framework, ICGC/GASO labels and GIEN-specific protocols are internal or fictional constructs unless a separately verifiable external instrument is identified. Keep them outside statutory-compliance counts and label them in every UI view, export and report. Do not describe an internal policy “promotion,” vote, or shadow replay as regulator approval.
