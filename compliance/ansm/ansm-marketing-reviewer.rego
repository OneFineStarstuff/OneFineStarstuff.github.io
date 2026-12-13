# ANSM marketing-compliance reviewer profile (WP-108).
# First domain-specific compliance-as-code profile beyond finance:
# promotional material for medicinal products under ANSM oversight, with
# GDPR handling for healthcare-professional (HCP) data.
#
# Fictional governance simulation artefact; deny-by-default by design.
package gien.compliance.ansm

import future.keywords.in

default allow := false

material := input.material

# Deny unless the submission carries a substantiation evidence digest.
deny[msg] {
    not material.substantiation_digest
    msg := "ANSM-R1: promotional material lacks a substantiation evidence digest"
}

# Deny off-label claims: every claim must be inside the approved SmPC scope.
deny[msg] {
    some claim in material.claims
    not claim.in_approved_scope
    msg := sprintf("ANSM-R2: off-label claim detected: %v", [claim.text])
}

# Demonstration-only check: the actual required particulars depend on the
# product, audience, medium and applicable French advertising rules.
deny[msg] {
    material.safety_information_required == true
    not material.mandatory_safety_information
    msg := "ANSM-R3: configured material category lacks required safety information"
}

# Demonstration-only privacy checks. Redaction is not treated as a universal
# GDPR requirement; the policy asks for documented purpose/basis and minimization.
deny[msg] {
    some r in material.references
    r.contains_hcp_personal_data
    not r.purpose_and_basis_documented
    msg := sprintf("ANSM-R4: purpose and processing basis not documented for reference %v", [r.id])
}

deny[msg] {
    some r in material.references
    r.contains_hcp_personal_data
    not r.data_minimized
    msg := sprintf("ANSM-R4: minimization review missing for reference %v", [r.id])
}

# Internal demo policy only. This is not a general EU AI Act duty to disclose
# AI assistance used to prepare promotional material.
deny[msg] {
    not material.ai_use_review_recorded
    msg := "ANSM-R5: internal AI-use review metadata missing"
}

allow {
    count(deny) == 0
}
