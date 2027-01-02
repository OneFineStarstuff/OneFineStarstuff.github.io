# trust_backbone.rego - Rego v1 merge policy for the GIEN / Sentinel trust backbone.
# Default deny. Input is the evidence report assembled by the trust-backbone gates.
# This policy was structurally checked only (no OPA binary in the build environment).

package trust

default allow := false

allow if {
	input.required_checks_nonempty == true
	input.approvals_required >= 1
	input.bypass_actors == 0
	input.provenance.verified == true
	input.sbom.present == true
	input.oscal.valid == true
	input.oscal.cross_refs_consistent == true
	input.pqc.params_approved == true
	input.worm.status == "COMMITTED"
	input.deployment.smoke == "PASS"
}

deny contains msg if {
	input.required_checks_nonempty != true
	msg := "G01 required_status_checks is empty; no gate can block a merge"
}

deny contains msg if {
	input.approvals_required < 1
	msg := "G01 required_approving_review_count must be at least 1"
}

deny contains msg if {
	input.bypass_actors != 0
	msg := "G01 bypass_actors must be empty; standing admin bypass defeats every other gate"
}

deny contains msg if {
	input.provenance.verified != true
	msg := "G01 head commit provenance is not verified"
}

deny contains msg if {
	input.sbom.present != true
	msg := "G02 SBOM missing"
}

deny contains msg if {
	input.oscal.valid != true
	msg := "G05 OSCAL artifact failed schema validation"
}

deny contains msg if {
	input.oscal.cross_refs_consistent != true
	msg := "G05 assessment-results references control ids absent from the SSP"
}

deny contains msg if {
	input.pqc.params_approved != true
	msg := "G06 cryptographic parameters are not approved (FIPS 203/204/205)"
}

deny contains msg if {
	input.worm.status != "COMMITTED"
	msg := "G07 audit batch is not committed to WORM storage"
}

deny contains msg if {
	input.deployment.smoke != "PASS"
	msg := "G09 post-deploy smoke test did not pass"
}
