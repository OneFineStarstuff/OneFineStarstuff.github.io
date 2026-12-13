# ANSM promotional-material policy example (WP-108)

Fictional, deny-by-default OPA/Rego example for review workflows around medicinal-product promotion. It is not an ANSM control catalogue, production policy, legal opinion or evidence of regulatory approval. The rules below are internal demonstration checks; they must not be presented as a complete statement of French advertising law.

## Mapping and limitations

| Rule | Demonstration check | Source / legal limitation |
|---|---|---|
| ANSM-R1 | Require a substantiation reference | Internal evidence-hygiene check; not represented as a standalone statutory requirement. |
| ANSM-R2 | Flag claims outside the approved product-information scope | Promotion is subject to French medicinal-product law and ANSM procedures; identify the exact product, audience, medium and current Code de la santé publique provision before relying on this check. |
| ANSM-R3 | Check required safety information for the configured audience/material type | Required particulars depend on the advertisement category and applicable instrument; the consumer-only example is not a complete rule. |
| ANSM-R4 | Require a documented purpose/basis and minimization when HCP personal data is present | GDPR principles include purpose limitation and data minimization; redaction is one possible measure, not a universal legal requirement. The example does not determine lawful basis. |
| ANSM-R5 | Require AI-use review metadata under this internal demo policy | This is not a general EU AI Act duty to disclose AI assistance in preparing promotional material. Assess Article 50 only where the actual generated/manipulated content falls within its specific scope. |

## Usage and status

    opa eval -d compliance/ansm/ansm-marketing-reviewer.rego -i material.json data.gien.compliance.ansm

A Rego `allow` result means only that the demonstration predicates passed for the supplied input. It does not grant an ANSM visa, establish advertising-law compliance, or prove GDPR lawfulness. Obtain current source documents and French legal/compliance review before using any profile for real material.

*Fictional-simulation disclaimer: this profile is a governance-simulation artefact and does not constitute legal or regulatory advice.*
## Usage

    opa eval -d compliance/ansm/ansm-marketing-reviewer.rego -i material.json data.gien.compliance.ansm

Gate decisions are written to the evidence ledger; the profile is advisory in the
M3 compliance matrix until college adjudication promotes it to enforced.

*Fictional-simulation disclaimer: this profile is a governance-simulation artefact and does not constitute legal or regulatory advice.*
