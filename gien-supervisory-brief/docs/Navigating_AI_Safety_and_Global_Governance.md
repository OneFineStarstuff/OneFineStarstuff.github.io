<title>Navigating the Landscape of AI Safety and Global Governance — Technical Report and Platform Blueprint (2026–2035)</title>

<abstract>
A four-part report. Part 1 defines the scope of AI safety across alignment, robustness, interpretability, fairness, agency and catastrophic risk. Part 2 surveys the current governance landscape — binding law, voluntary frameworks, standards, and multilateral initiatives — and separates what is enforceable from what is aspirational. Part 3 proposes the global mechanisms still missing: a treaty architecture, an independent standards body, an incident registry, compute governance, and a verification regime that can be audited by third parties. Part 4 converts all of it into an implementation blueprint for the fictional Sentinel/GIEN v2.4 platform, mapping each safety function to a component, a data flow and a measurable index. Real instruments are identified as real; GIEN, CFE-1.0, SGR-028 and the treaty instruments are fictional and labelled as such throughout.
</abstract>

<content>

## Part 1 — The scope of AI safety

**Alignment.** The property that a system's behaviour tracks intended goals under distribution shift, not merely on the training distribution. Operationally this is measured by drift under adversarial and out-of-distribution inputs, and by whether delegated sub-agents remain within their granted authority. In the platform, alignment maps to **A-SRI** and **Δ_drift**.

**Robustness.** Resistance to adversarial input, data poisoning, prompt injection and supply-chain compromise. For retrieval-augmented systems the attack surface is the corpus itself, so robustness is inseparable from provenance. Maps to adversarial threat heatmaps and the S_sys stress channel.

**Interpretability.** Two distinct needs: post-hoc explanation for affected individuals (a legal requirement under GDPR Article 22 and adverse-action regimes), and mechanistic understanding for engineers. These should not be conflated — the first is a rights obligation with a deadline, the second is a research programme.

**Fairness.** Parity, equalised odds and counterfactual stability across protected cohorts, with declared tolerances rather than principles. Maps to the **FairnessHeatmap** and parity dashboard.

**Agency and containment.** The frontier risk that grows fastest: systems that plan, delegate and persist. Controls are architectural — capability ceilings, recursion depth caps, kill-switches bound to auditable proof, and intervention verification. Maps to **A-SRI**, CI-003 and the Intervention Proof Verifier.

**Catastrophic and systemic risk.** Tail events whose probability cannot be estimated empirically. The honest treatment is scenario stress-testing plus explicitly labelled simulation, never a forecast presented as measurement. Maps to **p(doom)** and **p(doom)_kernel**, both permanently badged SIMULATION.

## Part 2 — The current landscape

**Binding and enforceable.** The EU AI Act (Regulation 2024/1689) is the only comprehensive horizontal regime in force, with risk tiers, Annex IV documentation, and high-risk obligations phasing in through 2026–2027. GDPR supplies rights and DPIA duties. DORA and NIS2 impose operational resilience and supply-chain obligations on financial and essential entities. SEC Rule 17a-4 mandates WORM retention. FCRA/ECOA govern adverse-action explainability. Sectoral conduct regimes — MAS FEAT, HKMA Fintech 2030 AI², FCA SMCR and Consumer Duty — bind firms rather than models.

**Voluntary but operationally serious.** NIST AI RMF 1.0 and the AI 600-1 GenAI profile are the most usable engineering artefacts available, but carry no enforcement. ISO/IEC 42001 certifies a management system, not outcomes. Frontier safety frameworks and pre-deployment evaluation commitments are firm-level and unevenly published.

**Multilateral and aspirational.** The Council of Europe framework convention, the G7 Hiroshima process, OECD principles, and UN-level expert processes establish norms and vocabulary but no verification. Nothing currently binds a model developer in one jurisdiction to an auditor in another.

**The gap.** Enforcement stops at borders while capability does not. Documentation requirements are satisfied by documents, not evidence. Every framework asks for assurance; none specifies a machine-verifiable artefact. That is the gap the fictional GIEN instruments satirise and the real system needs filled.

## Part 3 — Missing global mechanisms

1. **A treaty architecture with tiered obligations** — prohibited uses, high-risk duties, and frontier reporting — with mutual recognition of conformity assessment so a single evidence bundle satisfies multiple regulators.
2. **An independent standards and verification body**, funded by assessed contributions rather than industry, issuing test protocols and accrediting third-party auditors.
3. **A global incident registry** with mandatory reporting thresholds, anonymised aggregates, and reciprocity: report once, visible to all supervisors.
4. **Compute governance** as the most tractable lever — registration above a training-compute threshold, with know-your-customer duties on providers.
5. **A verification regime built on evidence, not attestation**: signed artefacts, reproducible evaluations, and a public verification harness any supervisor can run without trusting the developer.
6. **Liability allocation** that reaches the deployer and the upstream provider in proportion to control, or the accountability gap simply relocates.
7. **Funding and capacity** for regulators in smaller jurisdictions, or governance becomes a rich-country privilege.

## Part 4 — Platform blueprint: Sentinel / GIEN v2.4

**Architecture.** A read path (collectors → streaming bus → time-series store → index service → per-role BFF) and a write path (assessment service → evidence store → signing service → WORM ledger writer). Role and disclosure layer are orthogonal and URL-persisted, so a regulator can hand over an engineering deep link without losing context.

**Component mapping.** GovernanceStacks renders v2.4, Mesh v4.0 and SCP v3.0 health. SystemicRiskTelemetry renders the twelve indices with hand-rolled SVG. RAGHealthMonitor, RAGDataAudit and RAGDataProvenance cover retrieval assurance from corpus to citation; RAGStressTest attacks it. ComplianceMatrix maps controls to twenty frameworks with watermarked CSV and signed JSON export. OPAPolicyScanner and GovernancePolicySimulator evaluate Rego before deployment, with a plain-React diff so reviewers see exact rule changes. PromptArchitect handles template versioning and injection scanning. VoiceCommander wraps Web Speech API in an explicit grammar, with an emergency stop that is UI-only, confirmation-gated and audit-toasted. pqc_worm_logger anchors every artefact to a Merkle-DAG signed with ML-DSA-65.

**Measurable commitments.** Every safety function must produce a number: drift, parity gap, proof failure rate, attestation density, containment latency, evidence age. A control without a measurement is a claim, not a control.

**Roadmap 2026–2035.** 2026–2028: consolidate the planetary mesh, complete PQC migration, establish the evidence bundle as the unit of filing. 2028–2032: expand jurisdiction coverage, stand up continuous supervisory review, move from quarterly to streaming assurance. 2032–2038: multilateral recognition of evidence bundles and auditor accreditation. 2038–2045: autonomous oversight with human authority preserved by invariant. 2045 onward: governance of systems whose operators are themselves synthetic — the point at which constitutional constraints, not institutional goodwill, must carry the load.

</content>
