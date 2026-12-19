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

# Reject incomplete or malformed inputs so missing fields cannot pass by omission.
deny[msg] {
    not is_object(input.material)
    msg := "ANSM: material must be a JSON object"
}

deny[msg] {
    is_object(material)
    not is_array(material.claims)
    msg := "ANSM: material.claims must be an array"
}

deny[msg] {
    is_object(material)
    not is_array(material.references)
    msg := "ANSM: material.references must be an array"
}

deny[msg] {
    is_object(material)
    not is_boolean(material.safety_information_required)
    msg := "ANSM: material.safety_information_required must be a boolean"
}

deny[msg] {
    is_object(material)
    not is_boolean(material.ai_use_review_recorded)
    msg := "ANSM: material.ai_use_review_recorded must be a boolean"
}

deny[msg] {
    some claim in material.claims
    not is_boolean(claim.in_approved_scope)
    msg := "ANSM: each claim must include a boolean in_approved_scope value"
}

deny[msg] {
    some r in material.references
    not is_boolean(r.contains_hcp_personal_data)
    msg := "ANSM: each reference must state whether it contains HCP personal data"
}

deny[msg] {
    some r in material.references
    r.contains_hcp_personal_data
    not is_boolean(r.purpose_and_basis_documented)
    msg := sprintf("ANSM-R4: purpose/basis review missing for reference %v", [r.id])
}

deny[msg] {
    some r in material.references
    r.contains_hcp_personal_data
    not is_boolean(r.data_minimized)
    msg := sprintf("ANSM-R4: minimization review missing for reference %v", [r.id])
}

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
